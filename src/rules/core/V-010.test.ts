import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { Finding as FindingSchema } from "../../model/index.js";
import { seededRng } from "../../normalise/__fixtures__/ctx.js";
import { MINOR_KINDS } from "../../normalise/every-resource.js";
import { normaliseEvidence, normalisePolicyDocument } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { REGION_LABELS } from "../../obs/labels.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, RUN_ID, receipt } from "../__fixtures__/estate.js";
import {
  ADMIN_ARN,
  accessKeyRecordFor,
  cleanEstate,
  customerPolicyArn,
  doc,
  EC2_TRUST,
  EXTERNAL_TRUST,
  groupRecord,
  groupUnreadEstate,
  HUMAN_TRUST,
  h,
  IAM_FULL_ARN,
  LAMBDA_TRUST,
  LIST_ONLY_DOC,
  MFA_CONDITION,
  managedPolicyRecord,
  nodegroupRecord,
  OIDC_TRUST,
  POWER_USER_ARN,
  POWER_USER_DOC,
  podIdentityRecord,
  privescEstate,
  READ_ONLY_ARN,
  READ_ONLY_DOC,
  RECENT_USED,
  reportRow,
  roleRecord,
  S3_READ_ARN,
  S3_READ_DOC,
  STALE_USED,
  standingAdminEstate,
  statement,
  trust,
  userRecord,
  V010_FIXTURES,
  WILDCARD_ADMIN_DOC,
} from "../__fixtures__/V-010.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { enforceInvariants, runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { buildIamIndex, privilegeOf } from "../iam/privilege.js";
import { ruleContractViolations } from "../invariants.js";
import { AWS_REGIONS } from "../shared/regions.js";
import { CODES, NARROWER_TITLES, STALE_DAYS, TITLES, V010 } from "./V-010.js";
import { V035 } from "./V-035.js";

function run(evidence: EvidenceRecord[], over: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, ...over })));
  const out = runEngine([V010], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function codesOf(findings: readonly Finding[]): string[] {
  return findings.map((f) => String(f.facts.code)).sort();
}

function only(findings: readonly Finding[], code: string): Finding {
  const matching = findings.filter((f) => f.facts.code === code);
  expect(matching, code).toHaveLength(1);
  return matching[0] as Finding;
}

describe("V-010 from raw policy documents", () => {
  function policy(...Statement: Record<string, unknown>[]) {
    const parsed = normalisePolicyDocument(JSON.stringify({ Version: "2012-10-17", Statement }), "Policy", h);
    if (parsed === null) throw new Error("policy expected");
    return parsed.policy;
  }
  const allow = (Action: string) => ({ Effect: "Allow", Action, Resource: "*" });
  const blocked = ["Create*", "Put*", "Attach*", "Update*", "Add*", "Set*", "PassRole"].map((a) => `iam:${a}`);
  const deny = (Action: string[]) => policy({ Effect: "Deny", Action, Resource: "*" });
  const findings = (action: string, ...denies: Record<string, unknown>[]) =>
    run([
      roleRecord("raw-grants", {
        trust: HUMAN_TRUST,
        inline: [policy(allow(action), ...denies.map((d) => ({ Effect: "Deny", Resource: "*", ...d })))],
        lastUsed: RECENT_USED,
      }),
    ]).findings;

  it("reports a service user's administrator and data grants when a device it lists is not one", () => {
    const raw = (MFADevices: unknown) => {
      const r = normaliseEvidence(
        "iam.user",
        {
          UserName: "svc",
          UserId: "AIDAEXAMPLE0000000001",
          Arn: `arn:aws:iam::${ACCOUNT}:user/svc`,
          Path: "/",
          CreateDate: "2026-01-02T03:04:05Z",
          AttachedManagedPolicies: [
            { PolicyName: "admin", PolicyArn: ADMIN_ARN },
            { PolicyName: "reads", PolicyArn: S3_READ_ARN },
          ],
          UserPolicyList: [],
          GroupList: [],
          MFADevices,
        },
        {
          run_id: RUN_ID,
          account: ACCOUNT,
          region: "global",
          observed_at: RECENT_USED,
          source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: "0".repeat(64) },
          keyed: h,
          handles: new HandleTable({ rng: seededRng(7) }),
        },
      );
      if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
      const key = accessKeyRecordFor("AKIAEXAMPLE000000001", "svc", "Active", RECENT_USED);
      return run([
        r.record,
        { ...key, material: { ...key.material, UserId_h: r.record.resource.stable_id_h } },
        managedPolicyRecord(S3_READ_ARN, S3_READ_DOC),
      ]).findings.filter((f) => f.facts.code === "ADMIN_MANAGED" || f.facts.code === "WORKLOAD_READ");
    };
    for (const devices of [
      [],
      [null],
      [{}],
      [{ SerialNumber: 7 }],
      [{ SerialNumber: "   " }],
      [{ SerialNumber: "\t" }],
      ["unknown"],
    ]) {
      const name = JSON.stringify(devices);
      const rows = raw(devices);
      expect(codesOf(rows), name).toEqual(["ADMIN_MANAGED", "WORKLOAD_READ"]);
      for (const f of rows) {
        expect(f.severity.assigned, name).toBe("high");
        expect(f.facts, name).toMatchObject({ shape: "service", mfa: false });
      }
    }
    expect(raw([{ SerialNumber: `arn:aws:iam::${ACCOUNT}:mfa/svc` }])).toEqual([]);
  });

  it("retains grants when a Deny loses a tag key, operator or action", () => {
    for (const [Action, tag, code] of [
      ["*", "Cost Center", "WILDCARD_ADMIN"],
      ["iam:*", "a@b", "PRIVESC"],
      ["iam:PassRole", "a b", "PRIVESC"],
    ] as const) {
      const Condition = { StringEquals: { [`aws:PrincipalTag/${tag}`]: "x" } };
      expect(only(findings(Action, { Action, Condition }), code).severity.assigned).toBe("high");
    }
    for (const deny of [
      { Action: "*", Condition: { "unknown operator": { "aws:SourceIp": "x" } } },
      { Action: ["*", "invalid action"] },
      { NotAction: ["invalid action", "s3:ListBucket"] },
      { NotAction: ["*:*", "s3:ListBucket"] },
    ]) {
      expect(only(findings("*", deny), "WILDCARD_ADMIN").severity.assigned).toBe("high");
    }
    expect(findings("*", { Action: "*", Condition: {} }, { Action: "*" })).toEqual([]);
  });

  it("keeps the administrator grant of a role and a service user beside a Deny that proves nothing", () => {
    const denyAll = { Effect: "Deny", Action: "*", Resource: "*" };
    const admin = managedPolicyRecord(ADMIN_ARN, policy(allow("*")));
    const managed = (over: Record<string, unknown>) =>
      [
        roleRecord("svc", { trust: EC2_TRUST, attached: [ADMIN_ARN], inline: [policy({ ...denyAll, ...over })] }),
        userRecord("svc", { attached: [ADMIN_ARN], inline: [policy({ ...denyAll, ...over })] }),
      ].map((r) => run([r, admin]).findings.filter((f) => f.facts.code === "ADMIN_MANAGED"));
    expect(managed({})).toEqual([[], []]);
    for (const over of [
      { Principal: "*" },
      { NotPrincipal: "*" },
      { Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` } },
      { NotPrincipal: { AWS: `arn:aws:iam::${ACCOUNT}:root` } },
      { Principal: null },
      { NotResource: [] },
      { NotResource: null },
      { Resource: [] },
      { Resource: null },
    ])
      for (const rows of managed(over)) {
        expect(rows, JSON.stringify(over)).toHaveLength(1);
        expect(rows[0]?.severity.assigned, JSON.stringify(over)).toBe("high");
      }
    // An empty exclusion beside "every resource" does not hide the grant either.
    for (const NotResource of [[], null])
      expect(
        codesOf(
          run([roleRecord("own", { trust: EC2_TRUST, inline: [policy({ ...allow("*"), NotResource })] })]).findings,
        ),
      ).toEqual(["WILDCARD_ADMIN"]);
  });

  it("recognizes the service and action wildcard through normalization", () => {
    expect(only(findings("*:*"), "WILDCARD_ADMIN").severity.assigned).toBe("high");
    expect(findings("*", { Action: "*:*" })).toEqual([]);
    expect(policy({ Effect: "Deny", NotAction: ["*:*", "s3:ListBucket"], Resource: "*" }).Statement).toEqual([
      { Effect: "Deny", NotAction: ["*:*", "s3:ListBucket"], Resource: ["*"] },
    ]);
  });

  it("checks surviving escalation actions under NotAction boundaries on inline and managed admin", () => {
    const boundary = customerPolicyArn("partial-iam");
    for (const NotAction of ["iam:CreateUser", "iam:DeleteRolePermissionsBoundary", "iam:AttachGroupPolicy"]) {
      const cap = managedPolicyRecord(boundary, policy({ Effect: "Allow", NotAction: [NotAction], Resource: "*" }));
      for (const grant of [{ inline: [policy(allow("*"))] }, { attached: [ADMIN_ARN] }]) {
        const role = roleRecord("bounded-admin", { trust: EC2_TRUST, lastUsed: RECENT_USED, boundary, ...grant });
        const row = only(run([role, cap]).findings, "PRIVESC");
        expect(row.severity.assigned).toBe("high");
        expect(row.facts).toMatchObject({
          iam_all: false,
          pass_role: true,
          attach_group_policy: NotAction !== "iam:AttachGroupPolicy",
        });
        expect(row.evidence.map((c) => c.ref)).toContain(cap.eid);
      }
    }
  });

  it.each(["iam:GetAccountSummary", "iam:CreateUser", "iam:EnableMFADevice", "iam:CreateVirtualMFADevice"])(
    "keeps both active key findings high when a user or group denies %s",
    (Action) => {
      const deny = policy({ Effect: "Deny", Action, Resource: "*" });
      for (const onGroup of [false, true]) {
        const user = userRecord("member", {
          console: !onGroup,
          mfa: onGroup,
          groups: ["admins"],
          inline: onGroup ? [] : [deny],
        });
        const key = accessKeyRecordFor("AKIAV010ADM000000001", "member", "Active", RECENT_USED);
        const group = groupRecord("admins", { attached: [ADMIN_ARN], inline: onGroup ? [deny] : [] });
        const admin = managedPolicyRecord(ADMIN_ARN, policy(allow("*")));
        const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [user, group, key, admin] })));
        const out = runEngine([V010, V035], ctx, "detect");
        expect(out.errors).toEqual([]);
        expect(out.rejected).toEqual([]);
        const grant = only(out.findings, "PRIVESC");
        expect(grant.facts).toMatchObject({ shape: "human", last_use: "recent", group_grants: 1, pass_role: true });
        const unmapped = out.findings.find((f) => f.facts.check === "key_unmapped");
        expect(unmapped?.facts).toMatchObject({ administrator_key: true, new_key: false });
        for (const finding of [grant, unmapped]) {
          expect(finding?.severity.assigned).toBe("high");
          expect(finding?.evidence.map((c) => c.ref)).toEqual(
            expect.arrayContaining([user.eid, key.eid, group.eid, admin.eid]),
          );
        }
      }
    },
  );

  it("keeps a broad NotAction grant high when the role can remove its inline Deny", () => {
    const assess = (...NotAction: string[]) => {
      const broad = policy({ Effect: "Allow", NotAction, Resource: "*" });
      return run([roleRecord("limited", { trust: HUMAN_TRUST, inline: [broad, deny(blocked)] })]).findings;
    };
    const exclusions = ["iam:GetAccountSummary", "kms:ListKeys"];
    expect(only(assess(...exclusions), "PRIVESC")).toMatchObject({
      severity: { assigned: "high" },
      facts: { guard_removal: true, combo_actions: 0, pass_role: false },
    });
    // Without the way out, what is left is every key: kms:ListKeys is an action on none.
    expect(codesOf(assess(...exclusions, "iam:DeleteRolePolicy"))).toEqual(["KMS_STAR"]);
    expect(codesOf(assess(...exclusions, "iam:*"))).toEqual(["KMS_STAR"]);
    expect(assess("kms:*", "iam:DeleteRolePolicy")).toEqual([]);
  });

  it("catches removable Denies on explicit escalation grants and surviving second policies", () => {
    const putAndDelete = policy({ Effect: "Allow", Action: ["iam:Put*", "iam:Delete*"], Resource: "*" });
    const broadPattern = policy({
      Effect: "Allow",
      Action: ["iam:*Role*", "iam:*Policy*", "iam:*User*"],
      Resource: "*",
    });
    const combinedDeny = policy(allow("iam:*"), { Effect: "Deny", Action: blocked, Resource: "*" });
    const survivingGrant = policy({
      Effect: "Allow",
      Action: ["iam:PutRolePolicy", "iam:PutUserPolicy"],
      Resource: "*",
    });
    const irremovable = deny([...blocked, "iam:Delete*", "iam:Detach*", "iam:Remove*"]);

    const row1 = run([roleRecord("row1", { trust: HUMAN_TRUST, inline: [putAndDelete, deny(["iam:Put*"])] })]).findings;
    expect(only(row1, "PRIVESC")).toMatchObject({
      severity: { assigned: "high" },
      facts: { guard_removal: true, combo_actions: 0, pass_role: false },
    });

    const row2 = run([roleRecord("row2", { trust: HUMAN_TRUST, inline: [broadPattern, deny(blocked)] })]).findings;
    expect(only(row2, "PRIVESC")).toMatchObject({
      severity: { assigned: "high" },
      facts: { guard_removal: true, combo_actions: 0, pass_role: false },
    });

    const row5 = run([roleRecord("row5", { trust: HUMAN_TRUST, inline: [combinedDeny, survivingGrant] })]).findings;
    expect(only(row5, "PRIVESC")).toMatchObject({
      severity: { assigned: "high" },
      facts: { guard_removal: true, combo_actions: 0, pass_role: false },
    });

    const stopped = run([roleRecord("stopped", { trust: HUMAN_TRUST, inline: [broadPattern, irremovable] })]).findings;
    expect(stopped).toEqual([]);
  });

  it.each([
    ["IAMFullAccess", "inline", "iam:DeleteGroupPolicy"],
    ["IAMFullAccess", "attached", "iam:DetachGroupPolicy"],
    ["group inline", "inline", "iam:DeleteGroupPolicy"],
    ["user inline", "inline", "iam:DeleteGroupPolicy"],
    ["AdministratorAccess", "inline", "iam:DeleteGroupPolicy"],
    ["other group", "inline", "iam:DeleteGroupPolicy"],
  ] as const)("checks whether %s survives removal of a group's %s Deny", (source, kind, removal) => {
    const guard = customerPolicyArn("group-guard");
    const broad = policy(allow("iam:*"));
    const assess = (...alsoDenied: string[]) => {
      const limit = deny([...blocked, ...alsoDenied]);
      const user = userRecord("member", {
        console: true,
        groups: source === "other group" ? ["limited", "admins"] : ["limited"],
        inline: source === "user inline" ? [broad] : [],
      });
      const key = accessKeyRecordFor("AKIAV010ADM000000001", "member", "Active", RECENT_USED);
      const attached = kind === "attached" ? [guard] : [];
      const inline = kind === "inline" ? [limit] : [];
      if (source === "group inline") inline.push(broad);
      if (source === "IAMFullAccess") attached.push(IAM_FULL_ARN);
      if (source === "AdministratorAccess") attached.push(ADMIN_ARN);
      const evidence = [user, key, groupRecord("limited", { inline, attached })];
      if (kind === "attached") evidence.push(managedPolicyRecord(guard, limit));
      if (source === "other group") evidence.push(groupRecord("admins", { inline: [broad] }));
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence })));
      const out = runEngine([V010, V035], ctx, "detect");
      expect(out.errors).toEqual([]);
      expect(out.rejected).toEqual([]);
      return out.findings.filter((f) => f.facts.code === "PRIVESC" || f.facts.check === "key_unmapped");
    };
    const high = (rows: Finding[]) => {
      expect(only(rows, "PRIVESC")).toMatchObject({
        severity: { assigned: "high" },
        facts: { guard_removal: true, combo_actions: 0, pass_role: false },
      });
      expect(rows.find((f) => f.facts.check === "key_unmapped")).toMatchObject({
        severity: { assigned: "high" },
        facts: { administrator_key: true },
      });
    };
    high(assess());
    if (source === "user inline" || source === "other group") {
      high(assess(removal));
      expect(assess(removal, "iam:RemoveUserFromGroup")).toEqual([]);
    } else {
      expect(assess(removal)).toEqual([]);
    }
  });

  it("keeps same-account root trust low when a human administrator loses one read", () => {
    const trust = policy({
      Effect: "Allow",
      Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` },
      Action: "sts:AssumeRole",
    });
    const role = roleRecord("human", {
      trust,
      attached: [ADMIN_ARN],
      inline: [deny(["iam:GetAccountSummary"])],
      lastUsed: RECENT_USED,
    });
    const admin = managedPolicyRecord(ADMIN_ARN, policy(allow("*")));
    const rows = run([role, admin]).findings;
    expect(rows).toMatchObject([
      {
        facts: { code: "ACCOUNT_ROOT_ADMIN", shape: "human", account_root_trust: "unconditioned" },
        severity: { assigned: "low" },
      },
    ]);
    expect(rows[0]?.evidence.map((c) => c.ref)).toContain(admin.eid);
  });

  it.each(["role", "user"])("recognizes removable IAM limits on a broad %s grant", (kind) => {
    const guard = customerPolicyArn("guard");
    const name = kind === "role" ? "Role" : "User";
    const principal = kind === "role" ? roleRecord : userRecord;
    const assess = (identity: EvidenceRecord, ...policies: EvidenceRecord[]) => {
      const evidence = [identity, ...policies];
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence })));
      const tier = privilegeOf(ctx, buildIamIndex(ctx), identity).tier;
      const row = run(evidence).findings.find((f) => f.facts.code === "PRIVESC");
      return { tier, severity: row?.severity.assigned, removal: row?.facts.guard_removal };
    };
    const bounded = principal("bounded", { inline: [policy(allow("*"))], boundary: guard });
    const cap = (NotAction: string[]) =>
      managedPolicyRecord(guard, policy({ Effect: "Allow", NotAction, Resource: "*" }));
    const broad = policy(allow("iam:*"));
    const inline = (actions: string[]) => principal("inline", { inline: [broad, deny(actions)] });
    const attached = principal("attached", { inline: [broad], attached: [guard] });
    const high = { tier: "privesc", severity: "high", removal: true };
    expect(assess(bounded, cap(blocked))).toEqual(high);
    expect(assess(inline(blocked))).toEqual(high);
    expect(assess(attached, managedPolicyRecord(guard, deny(blocked)))).toEqual(high);
    const quiet = { tier: "scoped", severity: undefined, removal: undefined };
    // Everything outside IAM is left of a grant of any action, and is data the principal reads.
    const locked = cap([...blocked, `iam:Delete${name}PermissionsBoundary`]);
    expect(assess(bounded, locked)).toEqual({ ...quiet, tier: "data" });
    expect(assess(principal("bounded", { inline: [broad], boundary: guard }), locked)).toEqual(quiet);
    expect(assess(inline([...blocked, `iam:Delete${name}Policy`]))).toEqual(quiet);
    expect(assess(attached, managedPolicyRecord(guard, deny([...blocked, `iam:Detach${name}Policy`])))).toEqual(quiet);
    expect(assess(principal("narrow", { inline: [policy(allow(`iam:Delete${name}Policy`))] }))).toEqual(quiet);
  });

  it("reports source IP conditioned administrator grants at medium and leaves MFA break-glass grants quiet", () => {
    for (const shape of [{ Action: "*" }, { Action: "*:*" }, { NotAction: "s3:*" }]) {
      const rows = (Condition: object, ...extra: Record<string, unknown>[]) =>
        run([
          roleRecord("restricted", {
            trust: HUMAN_TRUST,
            inline: [policy({ Effect: "Allow", Resource: "*", ...shape, Condition }, ...extra)],
          }),
        ]).findings;
      const source = { IpAddress: { "aws:SourceIp": "192.0.2.0/24" } };
      expect(only(rows(source), "PRIVESC")).toMatchObject({
        severity: { assigned: "medium" },
        facts: { conditioned_privesc: true },
      });
      expect(rows(source, { Effect: "Deny", Action: "iam:*", Resource: "*" })).toEqual([]);
      expect(rows({ Bool: { "aws:MultiFactorAuthPresent": true } })).toEqual([]);
      expect(rows({ NumericLessThan: { "aws:MultiFactorAuthAge": 900 } })).toEqual([]);
      // Asking for no MFA restricts nobody: the grant is the administrator grant it would be without the condition.
      const open = (Condition?: object) =>
        run([
          roleRecord("restricted", {
            trust: HUMAN_TRUST,
            inline: [policy({ Effect: "Allow", Resource: "*", ...shape, ...(Condition && { Condition }) })],
          }),
        ]).findings.map((f) => [f.facts.code, f.severity.assigned]);
      expect(open({ Bool: { "aws:MultiFactorAuthPresent": false } })).toEqual(open());
      expect(open().length).toBeGreaterThan(0);
    }
  });

  it("grades group policy attachment and login profile updates as escalation", () => {
    for (const [action, key] of [
      ["iam:AttachGroupPolicy", "attach_group_policy"],
      ["iam:UpdateLoginProfile", "update_login_profile"],
    ] as const) {
      const row = only(findings(action), "PRIVESC");
      expect(row.severity.assigned).toBe("high");
      expect(row.facts).toMatchObject({ [key]: true, combo_actions: 1 });
      expect(findings(action, { Action: action })).toEqual([]);
    }
  });
});

describe("grants that name every resource of a kind, or the principal itself", () => {
  const iam = (resource: string, account = ACCOUNT) => `arn:aws:iam::${account}:${resource}`;
  const allow = (Action: string | string[], Resource: string | string[], over = {}) => ({
    Effect: "Allow",
    Action,
    Resource,
    ...over,
  });
  const policy = (...Statement: Record<string, unknown>[]) => {
    const parsed = normalisePolicyDocument(JSON.stringify({ Version: "2012-10-17", Statement }), "Policy", h);
    if (parsed === null) throw new Error("policy expected");
    return parsed.policy;
  };
  const roleArn = iam("role/worker");
  const holder = (statements: Record<string, unknown>[], opts = {}) => {
    const r = roleRecord("worker", { trust: LAMBDA_TRUST, inline: [policy(...statements)], ...opts });
    return { ...r, material: { ...r.material, Arn_h: h(roleArn) } };
  };
  const judged = (...statements: Record<string, unknown>[]) => run([holder(statements)]).findings;

  it.each([
    ["iam:PassRole", iam("role/*")],
    ["iam:PassRole", "arn:aws:iam::*:role/*"],
    ["iam:PassRole", iam("*")],
    ["iam:*", iam("role/*")],
    ["*", iam("role/*")],
    ["iam:CreateAccessKey", iam("user/*")],
    ["iam:AttachGroupPolicy", iam("group/*")],
    ["iam:CreatePolicyVersion", iam("policy/*")],
  ])("%s on %s is escalation at HIGH", (action, resource) => {
    const findings = judged(allow(action, resource));
    expect(codesOf(findings).filter((c) => c !== "WORKLOAD_READ")).toEqual(["PRIVESC"]);
    const f = only(findings, "PRIVESC");
    expect(f.severity.assigned).toBe("high");
    expect(f.title).toBe(NARROWER_TITLES.PRIVESC?.kind);
    expect(f.facts).toMatchObject({ grant_reach: "kind" });
  });

  it.each([
    ["iam:PassRole", iam("role/app-*")],
    ["iam:PassRole", iam("role/service/*")],
    ["iam:PassRole", iam("role/*", OTHER_ACCOUNT)],
    ["iam:PassRole", iam("user/*")],
    ["iam:CreateAccessKey", iam("role/*")],
    ["sts:AssumeRole", iam("role/*", OTHER_ACCOUNT)],
    ["kms:*", `arn:aws:kms:us-east-1:${ACCOUNT}:alias/*`],
    ["secretsmanager:GetSecretValue", `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:app/*`],
  ])("%s on %s is not", (action, resource) => {
    expect(judged(allow(action, resource))).toEqual([]);
  });

  it("holds a condition to the grade it had", () => {
    const passed = { StringEquals: { "iam:PassedToService": "ecs-tasks.amazonaws.com" } };
    expect(judged(allow("iam:PassRole", iam("role/*"), { Condition: passed }))).toEqual([]);
  });

  it("reports every key and every secret or role in reach of a workload", () => {
    const keys = judged(allow("kms:*", `arn:aws:kms:us-east-1:${ACCOUNT}:key/*`));
    expect(keys.map((f) => [f.title, f.severity.assigned])).toEqual([[NARROWER_TITLES.KMS_STAR?.kind, "high"]]);
    for (const [action, resource] of [
      ["secretsmanager:GetSecretValue", `arn:aws:secretsmanager:*:${ACCOUNT}:secret:*`],
      ["sts:AssumeRole", iam("role/*")],
    ] as const) {
      const reads = judged(allow(action, resource));
      expect(reads.map((f) => [f.title, f.severity.assigned])).toEqual([[NARROWER_TITLES.WORKLOAD_READ?.kind, "high"]]);
    }
  });

  it("says itself where the role may only write its own policies", () => {
    for (const action of ["iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:*"]) {
      const f = only(judged(allow(action, roleArn)), "PRIVESC");
      expect(f.severity.assigned, action).toBe("high");
      expect(f.title, action).toMatch(/itself$/);
      expect(f.facts, action).toMatchObject({ grant_reach: "self", pass_role: false });
    }
    // Another role, a key for itself, and a Deny on itself are no such grant.
    expect(judged(allow("iam:PutRolePolicy", iam("role/other")))).toEqual([]);
    expect(judged(allow("iam:UpdateAssumeRolePolicy", roleArn))).toEqual([]);
    expect(judged(allow("iam:PutRolePolicy", roleArn), { ...allow("iam:Put*", roleArn), Effect: "Deny" })).toEqual([]);
  });

  it("keeps the title of the widest grant", () => {
    const f = only(judged(allow("iam:PassRole", "*"), allow("iam:PutRolePolicy", roleArn)), "PRIVESC");
    expect(f.title).toBe(TITLES.PRIVESC);
    expect(f.facts).not.toHaveProperty("grant_reach");
  });

  it("says every resource whatever the order of the statements", () => {
    const grants = [allow("kms:*", `arn:aws:kms:us-east-1:${ACCOUNT}:key/*`), allow("kms:*", "*")];
    for (const order of [grants, [...grants].reverse()]) {
      const f = only(judged(...order), "KMS_STAR");
      expect(f.title).toBe(TITLES.KMS_STAR);
      expect(f.facts).not.toHaveProperty("grant_reach");
    }
  });

  it("is capped by a boundary, and reaches no further than one allows", () => {
    const bounded = (...statements: Record<string, unknown>[]) =>
      run([
        holder([allow("iam:PassRole", "*")], { boundary: iam("policy/cap") }),
        managedPolicyRecord(iam("policy/cap"), policy(...statements)),
      ]).findings;
    expect(bounded(allow("s3:*", "*"))).toEqual([]);
    expect(only(bounded(allow("iam:PassRole", iam("role/*"))), "PRIVESC").facts).toMatchObject({ grant_reach: "kind" });
    expect(only(bounded(allow("iam:*", "*")), "PRIVESC").title).toBe(TITLES.PRIVESC);
  });

  const deny = (Action: string | string[], Resource: string | string[], over = {}) => ({
    ...allow(Action, Resource, over),
    Effect: "Deny",
  });
  const secrets = (region: string, partition = "aws") =>
    `arn:${partition}:secretsmanager:${region}:${ACCOUNT}:secret:*`;
  const keys = (region: string, partition = "aws") => `arn:${partition}:kms:${region}:${ACCOUNT}:key/*`;

  it("is cancelled by a Deny on every resource of the kind", () => {
    expect(judged(allow("iam:PassRole", iam("role/*")), deny("iam:PassRole", iam("role/*")))).toEqual([]);
    expect(judged(allow("iam:PutRolePolicy", roleArn), deny("iam:*", iam("role/*")))).toEqual([]);
    expect(judged(allow("kms:*", keys("us-east-1")), deny("kms:*", keys("*")))).toEqual([]);
    expect(
      judged(allow("secretsmanager:GetSecretValue", secrets("*")), deny("secretsmanager:*", secrets("*"))),
    ).toEqual([]);
  });

  it("stands beside a Deny that leaves some of them", () => {
    const passes = allow("iam:PassRole", iam("role/*"));
    for (const partial of [
      deny("iam:PassRole", iam("role/admin")),
      deny("iam:PassRole", iam("user/*")),
      deny("iam:GetRole", iam("role/*")),
      deny("iam:PassRole", iam("role/*", OTHER_ACCOUNT)),
      deny("iam:PassRole", iam("role/*"), { Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } }),
      { Effect: "Deny", Action: "iam:PassRole", NotResource: iam("role/*") },
    ])
      expect(codesOf(judged(passes, partial)), JSON.stringify(partial)).toEqual(["PRIVESC"]);
    expect(codesOf(judged(allow("kms:*", keys("*")), deny("kms:*", keys("us-east-1"))))).toEqual(["KMS_STAR"]);
    const guarded = judged(allow("kms:*", keys("*")), deny(["kms:ScheduleKeyDeletion", "kms:DisableKey"], keys("*")));
    expect(codesOf(guarded)).toEqual(["KMS_STAR"]);
    // Roles of other accounts stay in reach.
    const assumes = allow("sts:AssumeRole", "arn:aws:iam::*:role/*");
    expect(codesOf(judged(assumes, deny("sts:AssumeRole", iam("role/*"))))).toEqual(["WORKLOAD_READ"]);
    expect(codesOf(judged(allow("sts:AssumeRole", "*"), deny("sts:AssumeRole", iam("role/*"))))).toEqual([
      "WORKLOAD_READ",
    ]);
  });

  it("cancels a grant on everything as it does one on every resource of the kind", () => {
    const every = (service: string, rest: string) => `arn:aws:${service}:*:*:${rest}`;
    for (const [action, code, covering, partial] of [
      ["iam:PassRole", "PRIVESC", "arn:aws:iam::*:role/*", iam("role/admin")],
      ["iam:PassRole", "PRIVESC", iam("role/*"), iam("user/*")],
      ["iam:CreateAccessKey", "PRIVESC", iam("user/*"), iam("role/*")],
      ["secretsmanager:GetSecretValue", "WORKLOAD_READ", every("secretsmanager", "secret:*"), secrets("us-east-1")],
      ["sts:AssumeRole", "WORKLOAD_READ", "arn:aws:iam::*:role/*", iam("role/*")],
      ["kms:*", "KMS_STAR", every("kms", "key/*"), keys("us-east-1")],
    ] as const) {
      const left = (resource: string) => codesOf(judged(allow(action, "*"), deny(action, resource)));
      expect(left(covering), `${action} ${covering}`).toEqual([]);
      expect(left(partial), `${action} ${partial}`).toEqual([code]);
    }
  });

  it("raises a principal no further than a boundary it cannot leave", () => {
    const own = allow("iam:PutRolePolicy", roleArn);
    const capped = (...statements: Record<string, unknown>[]) =>
      run([
        holder([own], { boundary: iam("policy/cap") }),
        managedPolicyRecord(iam("policy/cap"), policy(...statements)),
      ]).findings;
    expect(capped(allow(["s3:ListBucket", "logs:*"], "*"), own)).toEqual([]);
    for (const way of [
      { Effect: "Allow", NotAction: "iam:*", Resource: "*" },
      allow("s3:GetObject", "*"),
      allow("kms:*", keys("*")),
      allow("*", "*"),
      allow("iam:DeleteRolePermissionsBoundary", roleArn),
      allow("iam:PassRole", iam("role/*")),
    ])
      expect(only(capped(own, way), "PRIVESC").facts, JSON.stringify(way)).toMatchObject({ grant_reach: "self" });
    const locked = [allow("iam:*", roleArn), deny("iam:*PermissionsBoundary", roleArn)];
    expect(capped(...locked)).toEqual([]);
  });

  it("raises a principal by nothing a Deny takes back from the boundary", () => {
    const own = allow("iam:PutRolePolicy", roleArn);
    const held = (inBoundary: Record<string, unknown>[], ...beside: Record<string, unknown>[]) =>
      codesOf(
        run([
          holder([own, ...beside], { boundary: iam("policy/cap") }),
          managedPolicyRecord(iam("policy/cap"), policy(own, ...inBoundary)),
        ]).findings,
      );
    for (const [action, resource] of [
      ["kms:*", keys("*")],
      ["kms:*", keys("us-east-1")],
      ["secretsmanager:GetSecretValue", secrets("*")],
      ["secretsmanager:*", secrets("eu-west-1")],
      ["sts:AssumeRole", iam("role/*")],
      ["iam:PassRole", iam("role/*")],
      ["iam:CreateAccessKey", iam("user/*")],
      ["iam:DeleteRolePermissionsBoundary", roleArn],
    ] as const) {
      expect(held([allow(action, resource)]), action).toEqual(["PRIVESC"]);
      expect(held([allow(action, resource), deny(action, resource)]), action).toEqual([]);
      expect(held([allow(action, resource)], deny(action, resource)), action).toEqual([]);
      expect(held([allow(action, resource), deny(action, "*")]), action).toEqual([]);
    }
    // What a Deny leaves of it still counts.
    expect(held([allow("kms:*", keys("*")), deny("kms:*", keys("us-east-1"))])).toEqual(["PRIVESC"]);
    expect(held([allow("kms:*", keys("*")), deny("kms:Decrypt", keys("*"))])).toEqual(["PRIVESC"]);
  });

  describe("a grant held to some Regions", () => {
    const service = {
      "kms:*": { on: keys, code: "KMS_STAR" },
      "secretsmanager:GetSecretValue": { on: secrets, code: "WORKLOAD_READ" },
    } as const;
    it.each(Object.entries(service))("%s reaches only where its boundary does too", (action, { on, code }) => {
      const bounded = (grants: string[], cap: string[]) =>
        codesOf(
          run([
            holder(
              [
                allow(
                  action,
                  grants.map((region) => on(region)),
                ),
              ],
              { boundary: iam("policy/cap") },
            ),
            managedPolicyRecord(iam("policy/cap"), policy(...cap.map((region) => allow(action, on(region))))),
          ]).findings,
        );
      expect(bounded(["us-east-1"], ["eu-west-1"])).toEqual([]);
      expect(bounded(["us-*"], ["eu-*", "ap-south-1"])).toEqual([]);
      expect(bounded(["us-east-1"], ["us-east-1"])).toEqual([code]);
      expect(bounded(["us-east-1"], ["eu-west-1", "*"])).toEqual([code]);
      expect(bounded(["us-*"], ["*-1"])).toEqual([code]);
      expect(bounded(["us-east-1", "eu-west-1"], ["eu-*"])).toEqual([code]);
    });

    it.each(Object.entries(service))("%s is cancelled by the Denies that cover its Regions", (action, { on, code }) => {
      const denied = (grant: string, ...denies: string[]) =>
        codesOf(judged(allow(action, on(grant)), ...denies.map((region) => deny(action, on(region)))));
      expect(denied("us-east-1", "us-east-1")).toEqual([]);
      expect(denied("us-east-1", "us-*")).toEqual([]);
      expect(denied("us-east-*", "us-east-1", "us-east-2")).toEqual([]);
      expect(denied("us-east-1", "eu-west-1")).toEqual([code]);
      expect(denied("us-east-*", "us-east-1")).toEqual([code]);
      expect(denied("*", "us-*", "eu-*")).toEqual([code]);
    });

    it("is judged with its boundary and its Denies together", () => {
      const left = (...denies: Record<string, unknown>[]) =>
        codesOf(
          run([
            holder([allow("kms:*", "*"), ...denies], { boundary: iam("policy/cap") }),
            managedPolicyRecord(iam("policy/cap"), policy(allow("kms:*", [keys("us-east-1"), keys("eu-west-1")]))),
          ]).findings,
        );
      expect(left(deny("kms:*", keys("us-east-1")))).toEqual(["KMS_STAR"]);
      expect(left(deny("kms:*", keys("us-east-1")), deny("kms:*", keys("eu-*")))).toEqual([]);
    });

    it.each(Object.entries(service))("%s of any action is judged as if it were spelled out", (action, { on, code }) => {
      const bounded = (grant: Record<string, unknown>, ...cap: Record<string, unknown>[]) =>
        codesOf(
          run([
            holder([grant], { boundary: iam("policy/cap") }),
            managedPolicyRecord(iam("policy/cap"), policy(...cap)),
          ]).findings,
        );
      const some = allow(action, on("us-east-1"));
      for (const grant of [
        allow(action, "*"),
        allow("*", "*"),
        allow("*:*", "*"),
        { Effect: "Allow", NotAction: "s3:*", Resource: "*" },
      ]) {
        expect(bounded(grant, some), JSON.stringify(grant)).toEqual([code]);
        expect(bounded(grant, allow(action, "*")), JSON.stringify(grant)).toEqual([code]);
        expect(bounded(grant, some, deny(action, on("us-*"))), JSON.stringify(grant)).toEqual([]);
        expect(bounded(grant, allow("logs:*", "*")), JSON.stringify(grant)).toEqual([]);
      }
    });

    it.each(Object.entries(service))("%s is compared in the Regions of its own partition", (action, { on, code }) => {
      const gov = (region: string) => on(region, "aws-us-gov");
      const within = (grant: string, cap: string, ...denies: string[]) =>
        codesOf(
          run([
            holder([allow(action, grant), ...denies.map((region) => deny(action, gov(region)))], {
              boundary: iam("policy/cap"),
            }),
            managedPolicyRecord(iam("policy/cap"), policy(allow(action, cap))),
          ]).findings,
        );
      const bounded = (...denies: string[]) => within(gov("us-gov-*"), gov("*-west-1"), ...denies);
      expect(bounded()).toEqual([code]);
      expect(bounded("us-gov-east-1")).toEqual([code]);
      expect(bounded("us-gov-west-1")).toEqual([]);
      expect(bounded("us-gov-east-1", "us-gov-west-1")).toEqual([]);
      const both = [deny(action, gov("us-gov-east-1")), deny(action, gov("us-gov-west-1"))];
      expect(judged(allow(action, gov("us-gov-*")), ...both)).toEqual([]);
      // Both patterns match both GovCloud Regions, and no one Region of the aws partition.
      expect(within(gov("us-*"), gov("*o*-1"))).toEqual([code]);
      expect(within(on("us-*"), on("*o*-1"))).toEqual([]);
      // Every Region of the partition is denied, however wide the grant is written.
      for (const wide of ["*", gov("*"), gov("us-*")]) {
        expect(codesOf(judged(allow(action, wide))), wide).toEqual([code]);
        // A grant on everything reaches the other accounts too.
        const all = wide === "*" ? gov("us-gov-*").replace(ACCOUNT, "*") : gov("us-gov-*");
        expect(judged(allow(action, wide), deny(action, all)), wide).toEqual([]);
        expect(codesOf(judged(allow(action, wide), deny(action, gov("us-gov-east-1")))), wide).toEqual([code]);
      }
    });

    it("counts a batch read of secrets only where the single read is left", () => {
      const single = "secretsmanager:GetSecretValue";
      const batch = allow("secretsmanager:BatchGetSecretValue", "*");
      const bounded = (region: string, ...beside: Record<string, unknown>[]) =>
        run([
          holder([allow(single, secrets("us-east-1")), batch, ...beside], { boundary: iam("policy/cap") }),
          managedPolicyRecord(iam("policy/cap"), policy(allow(single, secrets(region)), batch)),
        ]).findings;
      expect(bounded("eu-west-1")).toEqual([]);
      const [f, ...rest] = bounded("us-east-1");
      expect(rest).toEqual([]);
      expect(f).toMatchObject({ title: NARROWER_TITLES.WORKLOAD_READ?.kind, facts: { grant_reach: "kind" } });
      expect(bounded("us-east-1", deny(single, "*"))).toEqual([]);
      expect(judged(batch)).toEqual([]);
      expect(judged(batch, allow(single, "*"), deny(single, "*"))).toEqual([]);
      expect(codesOf(judged(batch, allow(single, "*")))).toEqual(["WORKLOAD_READ"]);
    });

    it("keeps every key in reach beside a Deny of actions on no key", () => {
      const own = allow("iam:PutRolePolicy", roleArn);
      const star = (grant: string, ...denies: Record<string, unknown>[]) =>
        codesOf(judged(allow("kms:*", grant), ...denies));
      const raised = (...denies: Record<string, unknown>[]) =>
        codesOf(
          run([
            holder([own], { boundary: iam("policy/cap") }),
            managedPolicyRecord(iam("policy/cap"), policy(own, allow("kms:*", keys("us-east-1")), ...denies)),
          ]).findings,
        );
      for (const none of ["kms:ListKeys", ["kms:ListKeys", "kms:ListAliases", "kms:CreateKey"], "kms:List*"]) {
        const beside = deny(none, "*");
        expect(star(keys("us-east-1"), beside), String(none)).toEqual(["KMS_STAR"]);
        expect(star("*", beside), String(none)).toEqual(["KMS_STAR"]);
        expect(raised(beside), String(none)).toEqual(["PRIVESC"]);
      }
      for (const all of [deny("kms:*", "*"), { Effect: "Deny", NotAction: "kms:ListKeys", Resource: "*" }]) {
        expect(star(keys("us-east-1"), all), JSON.stringify(all)).toEqual([]);
        expect(star("*", all), JSON.stringify(all)).toEqual([]);
      }
      expect(raised(deny("kms:*", "*"))).toEqual([]);
    });

    it("judges a boundary of a NotAction as the same allowance beside a Deny of what it leaves out", () => {
      const own = allow("iam:PutRolePolicy", roleArn);
      const except = (NotAction: string | string[], Resource: string) => ({ Effect: "Allow", NotAction, Resource });
      const under = (grant: Record<string, unknown>, ...cap: Record<string, unknown>[]) =>
        codesOf(
          run([
            holder([grant], { boundary: iam("policy/cap") }),
            managedPolicyRecord(iam("policy/cap"), policy(...cap)),
          ]).findings,
        );
      const every = keys("us-east-1");
      for (const [left, stays] of [
        ["kms:ListKeys", true],
        [["kms:ListKeys", "kms:Decrypt"], true],
        ["kms:*", false],
        [["kms:ListKeys", "kms:?*"], false],
      ] as const) {
        const out = [left].flat();
        for (const cap of [[except(out, every)], [allow("kms:*", every), deny(out, "*")]]) {
          expect(under(allow("kms:*", "*"), ...cap), JSON.stringify(cap)).toEqual(stays ? ["KMS_STAR"] : []);
          expect(under(allow("kms:*", every), ...cap), JSON.stringify(cap)).toEqual(stays ? ["KMS_STAR"] : []);
          expect(under(own, own, ...cap), JSON.stringify(cap)).toEqual(stays ? ["PRIVESC"] : []);
        }
      }
      // What one leaves out the other may still allow, and nothing is left where a Deny takes the rest.
      const butDecrypt = "abcefghijklmnopqrstuvwxyz"
        .split("")
        .map((c) => `kms:${c}*`)
        .concat("kms:Der*", "kms:Di*", "kms:Del*", "kms:Deca*");
      expect(under(allow("kms:*", every), except(butDecrypt, every))).toEqual(["KMS_STAR"]);
      expect(under(allow("kms:*", every), except(butDecrypt, every), deny("kms:Decrypt", "*"))).toEqual([]);
    });

    it("judges a grant of a NotAction as every key action beside a Deny of what it leaves out", () => {
      const every = keys("us-east-1");
      const except = (NotAction: string | string[], Resource: string) => ({ Effect: "Allow", NotAction, Resource });
      const kms = JSON.parse(readFileSync("data/iam/service-reference.json", "utf8")).services.kms.actions;
      const onKeys = Object.keys(kms).filter((name) => "key" in kms[name].resources);
      expect(onKeys).toContain("Decrypt");
      // All but these of the actions AWS lists on a key.
      const leaving = (...kept: string[]) => [
        "iam:*",
        ...onKeys.map((name) => `kms:${name}`).filter((name) => !kept.includes(name)),
      ];
      const under = (grant: Record<string, unknown>[], ...cap: Record<string, unknown>[]) =>
        run([
          holder(grant, { boundary: iam("policy/cap") }),
          managedPolicyRecord(iam("policy/cap"), policy(...cap)),
        ]).findings.filter((f) => f.facts.code === "KMS_STAR");
      const star = (found: readonly Finding[]) =>
        found.filter((f) => f.facts.code === "KMS_STAR").map((f) => [f.title, f.severity.assigned]);
      const kind = [[NARROWER_TITLES.KMS_STAR?.kind, "high"]];
      const all = [[TITLES.KMS_STAR, "high"]];

      for (const [out, stays] of [
        [["kms:ListKeys"], true],
        [["kms:List*", "kms:CreateKey"], true],
        [["kms:Decrypt"], true],
        [leaving("kms:Decrypt"), true],
        [leaving(), false],
        [["kms:*"], false],
      ] as const) {
        const left = [...out];
        const name = JSON.stringify(left);
        // Alone, on the keys of a Region and on everything.
        expect(star(judged(except(left, every))), name).toEqual(stays ? kind : []);
        expect(star(judged(allow("kms:*", every), deny(left, "*"))), name).toEqual(stays ? kind : []);
        expect(star(judged(except(["iam:*", ...left], "*"))), name).toEqual(stays ? all : []);
        // Under a boundary, and beside a Deny of actions on no key.
        expect(star(under([except(left, every)], allow("kms:*", "*"))), name).toEqual(stays ? kind : []);
        expect(star(under([except(left, every)], except("kms:ListKeys", every))), name).toEqual(stays ? kind : []);
        expect(star(judged(except(left, every), deny("kms:List*", "*"))), name).toEqual(stays ? kind : []);
        expect(star(judged(except(left, every), deny("kms:*", every))), name).toEqual([]);
      }

      // The grant, the boundary and the Denies must leave the same action, in the same Region.
      const butDecrypt = except("kms:Decrypt", every);
      const decrypt = except(leaving("kms:Decrypt"), every);
      const decryptOrSign = except(leaving("kms:Decrypt", "kms:Sign"), every);
      expect(star(under([butDecrypt], decrypt))).toEqual([]);
      expect(star(under([decrypt], butDecrypt))).toEqual([]);
      expect(star(under([butDecrypt], except(leaving("kms:Decrypt"), keys("eu-west-1"))))).toEqual([]);
      expect(star(under([decrypt], allow("kms:*", keys("eu-west-1"))))).toEqual([]);
      expect(star(judged(decrypt, deny("kms:Decrypt", every)))).toEqual([]);
      expect(star(judged(decrypt, deny("kms:Sign", every)))).toEqual(kind);
      expect(star(under([butDecrypt], decryptOrSign))).toEqual(kind);
      expect(star(under([butDecrypt, deny("kms:Sign", "*")], decryptOrSign))).toEqual([]);
      expect(star(under([butDecrypt], decryptOrSign, deny("kms:Sign", every)))).toEqual([]);

      // A boundary that allows only another action on everything does not widen what is left on the keys it names.
      const wide = except(["iam:*", "kms:Decrypt"], "*");
      const decryptAnywhere = except(leaving("kms:Decrypt"), "*");
      expect(star(under([wide], decryptAnywhere))).toEqual([]);
      expect(star(under([wide], decryptAnywhere, allow("kms:*", every)))).toEqual(kind);
      expect(star(under([wide], allow("kms:*", "*")))).toEqual(all);
    });

    const under = (grant: Record<string, unknown>[], ...cap: Record<string, unknown>[]) =>
      run([holder(grant, { boundary: iam("policy/cap") }), managedPolicyRecord(iam("policy/cap"), policy(...cap))])
        .findings;
    const star = (found: readonly Finding[]) =>
      found.filter((f) => f.facts.code === "KMS_STAR").map((f) => [f.title, f.severity.assigned]);
    const onEveryKey = [[NARROWER_TITLES.KMS_STAR?.kind, "high"]];
    const onEverything = [[TITLES.KMS_STAR, "high"]];
    const every = keys("us-east-1");
    const reference = JSON.parse(readFileSync("data/iam/service-reference.json", "utf8")).services.kms.actions;
    const keyWrites = Object.keys(reference).filter(
      (name) => reference[name].write && "key" in reference[name].resources,
    );

    it("counts every write AWS lists on a key", () => {
      expect(keyWrites).toHaveLength(37);
      expect(keyWrites).toEqual(
        expect.arrayContaining(["Decapsulate", "Encapsulate", "SynchronizeMultiRegionKey", "UpdateKeyDescription"]),
      );
    });

    it.each(keyWrites.map((name) => `kms:${name}`))("reports every key where %s alone is left on it", (action) => {
      const others = keyWrites.map((name) => `kms:${name}`).filter((name) => name !== action);
      const butIt = { Effect: "Deny", NotAction: action, Resource: "*" };
      expect(star(judged(allow("kms:*", every), butIt))).toEqual(onEveryKey);
      expect(star(judged(allow("kms:*", "*"), butIt))).toEqual(onEverything);
      expect(star(judged(allow("kms:*", every), butIt, deny(action, "*")))).toEqual([]);
      const leaves = { Effect: "Allow", NotAction: ["iam:*", ...others], Resource: every };
      expect(star(judged(leaves))).toEqual(onEveryKey);
      expect(star(under([allow("kms:*", every)], leaves))).toEqual(onEveryKey);
    });

    it("takes a boundary that allows one key action for one that denies all the others", () => {
      const butLists = (Resource: string) => ({ Effect: "Allow", NotAction: "kms:ListKeys", Resource });
      const one = (on: string) => [
        [allow("kms:Decrypt", on)],
        [allow(["s3:*", "kms:Decr*"], on)],
        [allow("kms:*", on), { Effect: "Deny", NotAction: ["iam:*", "kms:Decrypt"], Resource: on }],
      ];
      for (const cap of one(every))
        for (const grant of [butLists(every), butLists("*"), allow("kms:*", every), allow("kms:*", "*")])
          expect(star(under([grant], ...cap)), JSON.stringify([grant, cap])).toEqual(onEveryKey);
      for (const cap of one("*")) {
        expect(star(under([allow("kms:*", "*")], ...cap)), JSON.stringify(cap)).toEqual(onEverything);
        expect(star(under([allow("kms:*", every)], ...cap)), JSON.stringify(cap)).toEqual(onEveryKey);
        // What the principal may write itself is held to the same allowance.
        const own = allow("iam:PutRolePolicy", roleArn);
        expect(codesOf(under([own], own, ...cap)), JSON.stringify(cap)).toEqual(["PRIVESC"]);
      }
      for (const action of keyWrites.map((name) => `kms:${name}`))
        expect(star(under([allow("kms:*", every)], allow(action, every))), action).toEqual(onEveryKey);
      // One on no key leaves none, and a grant of one action is still no grant of them all.
      expect(star(under([allow("kms:*", every)], allow("kms:ListKeys", "*")))).toEqual([]);
      expect(star(under([allow("kms:*", every)], allow("kms:Decrypt", keys("eu-west-1"))))).toEqual([]);
      expect(star(under([allow("kms:Decrypt", every)], allow("kms:*", "*")))).toEqual([]);
      expect(star(judged(allow("kms:Decrypt", every)))).toEqual([]);
    });

    it("reads what a NotResource leaves out, of a Deny, a boundary and a grant", () => {
      const except = (Effect: string, NotResource: string | string[], Action = "kms:*") => ({
        Effect,
        Action,
        NotResource,
      });
      const west = keys("us-west-2");
      const oneKey = `arn:aws:kms:us-east-1:${ACCOUNT}:key/0a1b2c3d-0000-4000-8000-000000000000`;
      for (const [out, stays] of [
        [west, false],
        [[west, keys("eu-*")], false],
        ["arn:aws:s3:::site/*", false],
        // Every key but one is denied: what is left is no grant on every key.
        [[west, oneKey], false],
        [keys("eu-*"), false],
        [every, true],
        [[west, every], true],
        [keys("us-*"), true],
        [keys("*"), true],
        ["arn:aws:kms:*:*:key/*", true],
        ["arn:*:*:*:*:*", true],
        ["*", true],
      ] as const) {
        const left = [...[out].flat()];
        const name = JSON.stringify(left);
        const want = stays ? onEveryKey : [];
        expect(star(judged(allow("kms:*", every), except("Deny", left))), name).toEqual(want);
        expect(star(under([allow("kms:*", every)], allow("kms:*", "*"), except("Deny", left))), name).toEqual(want);
        // An Allow is the other way round, and stands on all but the one key.
        const allowed = stays ? [] : onEveryKey;
        expect(star(under([allow("kms:*", every)], except("Allow", left))), name).toEqual(allowed);
      }
      const all = allow("kms:*", "*");
      expect(star(judged(all, except("Deny", west)))).toEqual(onEveryKey);
      expect(star(judged(all, except("Deny", [west, oneKey]), deny("kms:*", west)))).toEqual([]);
      expect(star(judged(all, except("Deny", west, "kms:Decrypt")))).toEqual(onEverything);
      expect(star(under([all], except("Allow", west)))).toEqual(onEveryKey);
      expect(star(under([all], except("Allow", oneKey)))).toEqual(onEverything);
      expect(star(judged(except("Allow", west)))).toEqual(onEveryKey);
      expect(star(judged(except("Allow", west), except("Allow", every)))).toEqual(onEverything);
      expect(star(judged(except("Allow", west), deny("kms:*", keys("*").replace(ACCOUNT, "*"))))).toEqual([]);
      expect(star(judged(except("Allow", "arn:aws:kms:*:*:key/*")))).toEqual([]);
    });

    it("lets a Deny prove nothing where the record does not say what its NotResource leaves out", () => {
      const spared = policy(allow("kms:*", every), {
        Effect: "Deny",
        Action: "kms:*",
        NotResource: keys("us-west-2"),
      });
      const stored = JSON.parse(JSON.stringify(spared, (k, v) => (k === "NotResourceEvery" ? undefined : v)));
      const of = (inline: typeof spared) =>
        star(run([{ ...roleRecord("worker", { trust: LAMBDA_TRUST, inline: [inline] }) }]).findings);
      expect(of(spared)).toEqual([]);
      expect(of(stored)).toEqual(onEveryKey);
    });

    it("says every resource only where no Region is taken back", () => {
      const all = allow("kms:*", "*");
      const anyKeys = (region: string) => `arn:aws:kms:${region}:*:key/*`;
      const but = (...kept: string[]) => AWS_REGIONS.filter((region) => !kept.includes(region)).map(anyKeys);
      for (const kept of [["us-east-1"], ["us-east-1", "eu-west-1"], AWS_REGIONS.slice(1)]) {
        const name = kept.join();
        expect(star(judged(all, deny("kms:*", but(...kept)))), name).toEqual(onEveryKey);
        expect(star(judged(all, ...but(...kept).map((on) => deny("kms:*", on)))), name).toEqual(onEveryKey);
        // The same Regions, left by a boundary.
        expect(star(under([all], allow("kms:*", kept.map(anyKeys)))), name).toEqual(onEveryKey);
        expect(star(under([all], allow("kms:*", "*"), deny("kms:*", but(...kept)))), name).toEqual(onEveryKey);
      }
      expect(star(judged(all, deny("kms:*", but())))).toEqual([]);
      expect(star(judged(all))).toEqual(onEverything);
      // Some actions taken back in a Region leave the others in all of them, but no two halves make a whole.
      expect(star(judged(all, deny("kms:Decrypt", but("us-east-1"))))).toEqual(onEverything);
      const half = [deny("kms:*", every)].map((s) => ({ ...s, Action: undefined, NotAction: "kms:Sign" }));
      const rest = { Effect: "Deny", NotAction: "kms:Decrypt", Resource: but("us-east-1") };
      expect(star(judged(all, ...half, rest, deny("kms:Sign", but("us-east-1"))))).toEqual(onEveryKey);
      // A Deny in a partition the account is not in takes nothing back.
      expect(star(judged(all, deny("kms:*", "arn:*:kms:us-gov-*:*:key/*")))).toEqual(onEverything);
      const read = (...denies: Record<string, unknown>[]) =>
        only(judged(allow("secretsmanager:GetSecretValue", "*"), ...denies), "WORKLOAD_READ").title;
      const secret = "secretsmanager:GetSecretValue";
      expect(read()).toBe(TITLES.WORKLOAD_READ);
      expect(
        read(
          deny(
            secret,
            but("us-east-1").map((on) => on.replace("kms", "secretsmanager").replace("key/", "secret:")),
          ),
        ),
      ).toBe(NARROWER_TITLES.WORKLOAD_READ?.kind);
    });

    it("knows every Region the metrics name", () => {
      expect([...AWS_REGIONS, "global"].sort()).toEqual([...REGION_LABELS].sort());
    });
  });

  it("does not take every role under a path for every role", () => {
    expect(judged(allow("iam:PassRole", iam("role/*/*")))).toEqual([]);
    const passes = allow("iam:PassRole", iam("role/*"));
    expect(codesOf(judged(passes, deny("iam:PassRole", iam("role/*/*"))))).toEqual(["PRIVESC"]);
  });

  it("caps a grant of every key action at the keys a boundary allows", () => {
    const [f, ...rest] = run([
      holder([allow("kms:*", "*")], { boundary: iam("policy/cap") }),
      managedPolicyRecord(iam("policy/cap"), policy(allow("kms:*", keys("*")))),
    ]).findings;
    expect(rest).toEqual([]);
    expect(f).toMatchObject({ title: NARROWER_TITLES.KMS_STAR?.kind, facts: { grant_reach: "kind" } });
  });

  it("knows the user who may write their own policies through the variable for their name", () => {
    const user = (...statements: Record<string, unknown>[]) => {
      const r = userRecord("worker", { inline: [policy(...statements)] });
      return run([{ ...r, material: { ...r.material, Arn_h: h(iam("user/worker")) } }]).findings;
    };
    const named = iam(`user/\${aws:username}`);
    const f = only(user(allow("iam:PutUserPolicy", named)), "PRIVESC");
    expect(f).toMatchObject({ title: NARROWER_TITLES.PRIVESC?.self, severity: { assigned: "high" } });
    expect(user(allow(["iam:CreateAccessKey", "iam:UpdateLoginProfile"], named))).toEqual([]);
    expect(user(allow("iam:PutUserPolicy", iam(`user/\${aws:username}`, OTHER_ACCOUNT)))).toEqual([]);
    expect(user(allow("iam:PutUserPolicy", named), deny("iam:Put*", named))).toEqual([]);
  });
});

describe("what a NotResource leaves of an administrator grant, and of a grant on the principal itself", () => {
  const iam = (resource: string, account = ACCOUNT) => `arn:aws:iam::${account}:${resource}`;
  const keys = (region: string) => `arn:aws:kms:${region}:${ACCOUNT}:key/*`;
  type Statement = Record<string, unknown>;
  const on = (Effect: string, Action: string | string[], Resource: string | string[]) => ({ Effect, Action, Resource });
  const but = (Effect: string, Action: string | string[], NotResource: string | string[]) => ({
    Effect,
    Action,
    NotResource,
  });
  const versioned = (Version: string | undefined, ...Statement: Statement[]) => {
    const parsed = normalisePolicyDocument(JSON.stringify({ Version, Statement }), "Policy", h);
    if (parsed === null) throw new Error("policy expected");
    return parsed.policy;
  };
  const policy = (...Statement: Statement[]) => versioned("2012-10-17", ...Statement);
  const CAP = iam("policy/cap");
  const own = { role: iam("role/worker"), user: iam("user/worker") };
  const holds = (kind: "role" | "user", grants: Statement[], cap?: Statement[]) => {
    const opts = { inline: grants.map((s) => policy(s)), ...(cap && { boundary: CAP }) };
    const r = kind === "role" ? roleRecord("worker", { trust: LAMBDA_TRUST, ...opts }) : userRecord("worker", opts);
    expect(r.material.Arn_h).toBe(h(own[kind]));
    return run([r, ...(cap ? [managedPolicyRecord(CAP, policy(...cap))] : [])]).findings;
  };
  const read = (found: readonly Finding[]) =>
    found.map((f) => [f.facts.code, f.facts.grant_reach ?? "all", f.severity.assigned]);
  const everything = on("Allow", "*", "*");
  // The same Deny beside the grant, and in a boundary that allows all else.
  const both = (grant: Statement, deny: Statement) => [
    holds("role", [grant, deny]),
    holds("role", [grant], [everything, deny]),
  ];

  it("reports every key where a Deny leaves an administrator only those", () => {
    const direct = read(holds("role", [on("Allow", "*", keys("us-east-1"))]));
    expect(direct).toEqual([["KMS_STAR", "kind", "high"]]);
    for (const grant of [everything, on("Allow", "*:*", "*"), { Effect: "Allow", NotAction: "s3:*", Resource: "*" }])
      for (const found of both(grant, but("Deny", "*", keys("us-east-1")))) {
        expect(read(found), JSON.stringify(grant)).toEqual(direct);
        expect(found[0]?.title).toBe(NARROWER_TITLES.KMS_STAR?.kind);
      }
    // The policy AWS manages for administrators is read the same.
    const managed = roleRecord("worker", { trust: LAMBDA_TRUST, attached: [ADMIN_ARN], boundary: CAP });
    const cap = managedPolicyRecord(CAP, policy(everything, but("Deny", "*", keys("us-east-1"))));
    expect(read(run([managed, cap]).findings)).toEqual(direct);
  });

  it("reports each action by what is left of it, and nothing where a Deny leaves no kind of resource", () => {
    const secrets = `arn:aws:secretsmanager:*:${ACCOUNT}:secret:*`;
    for (const [left, want] of [
      [secrets, { WORKLOAD_READ: { secret_read: true, s3_get_object: false, sts_assume_role: false } }],
      ["arn:aws:s3:::*", { WORKLOAD_READ: { secret_read: false, s3_get_object: true, sts_assume_role: false } }],
      ["arn:aws:s3:::*/*", { WORKLOAD_READ: { secret_read: false, s3_get_object: true, sts_assume_role: false } }],
      [
        iam("role/*"),
        {
          PRIVESC: { pass_role: true, put_role_policy: true, create_access_key: false, iam_all: false },
          WORKLOAD_READ: { secret_read: false, s3_get_object: false, sts_assume_role: true },
        },
      ],
      [[keys("*"), iam("user/*")], { KMS_STAR: {}, PRIVESC: { create_access_key: true, pass_role: false } }],
      ["arn:aws:s3:::site/*", {}],
      [iam("role/other"), {}],
      ["arn:aws:kms:us-east-1:111122223333:key/0a1b2c3d-0000-4000-8000-000000000000", {}],
      [["arn:aws:dynamodb:*:*:table/*", "arn:aws:s3:::logs-*"], {}],
    ] as const)
      for (const found of both(everything, but("Deny", "*", [left].flat()))) {
        expect(codesOf(found), JSON.stringify(left)).toEqual(Object.keys(want));
        for (const f of found) expect(f.facts).toMatchObject(want[f.facts.code as keyof typeof want] ?? {});
      }
  });

  it("knows a function and an instance a Deny takes from a role that may pass every other", () => {
    const facts = (...left: string[]) =>
      only(holds("role", [everything, but("Deny", "*", [iam("role/*"), ...left])]), "PRIVESC").facts;
    expect(facts()).toMatchObject({ pass_role_create_function: false, pass_role_run_instances: false });
    expect(facts("arn:aws:lambda:*:*:function:*")).toMatchObject({ pass_role_create_function: true });
    expect(facts("arn:aws:ec2:*:*:*")).toMatchObject({ pass_role_run_instances: true });
  });

  it("keeps an administrator where all of IAM is left, or the record does not say what is", () => {
    for (const left of [iam("*"), "arn:aws:iam::*:*", "arn:aws:iam::*"])
      for (const found of both(everything, but("Deny", "*", left)))
        expect(codesOf(found), JSON.stringify(left)).toEqual(["WILDCARD_ADMIN"]);
    const stored = JSON.parse(
      JSON.stringify(policy(everything, but("Deny", "*", keys("us-east-1"))), (k, v) =>
        /^(?:Not)?Resource(?:Every|Some|Self)$/.test(k) ? undefined : v,
      ),
    );
    expect(codesOf(run([roleRecord("worker", { trust: LAMBDA_TRUST, inline: [stored] })]).findings)).toEqual([
      "WILDCARD_ADMIN",
    ]);
  });

  it("reads what a grant or a boundary itself leaves out of IAM", () => {
    const noIam = but("Allow", "*", iam("*"));
    const rest = ["KMS_STAR", "WORKLOAD_READ"];
    expect(codesOf(holds("role", [noIam]))).toEqual(rest);
    expect(codesOf(holds("role", [everything], [noIam]))).toEqual(rest);
    expect(codesOf(holds("role", [{ Effect: "Allow", NotAction: "s3:*", NotResource: iam("*") }]))).toEqual(rest);
    // A Deny of all of IAM by its ARN is the same.
    for (const found of both(everything, on("Deny", "iam:*", iam("*")))) expect(codesOf(found)).toEqual(rest);
    // Without the roles, the users are still there to take.
    const noRoles = but("Allow", "*", iam("role/*"));
    for (const found of [holds("role", [noRoles]), holds("role", [everything], [noRoles])])
      expect(only(found, "PRIVESC").facts).toMatchObject({ pass_role: false, create_access_key: true });
    // Two that leave out different kinds leave nothing out together, and one role is not every role.
    expect(codesOf(holds("role", [noRoles, but("Allow", "*", iam("user/*"))]))).toContain("WILDCARD_ADMIN");
    expect(codesOf(holds("role", [but("Allow", "*", iam("role/other"))]))).toEqual(["WILDCARD_ADMIN"]);
  });

  it("reads a grant of all of IAM the same", () => {
    const all = on("Allow", "iam:*", "*");
    expect(only(holds("role", [all]), "PRIVESC").facts).toMatchObject({ iam_all: true });
    for (const found of both(all, but("Deny", "*", keys("us-east-1")))) expect(found).toEqual([]);
    for (const found of both(all, but("Deny", "iam:*", iam("role/*"))))
      expect(only(found, "PRIVESC").facts).toMatchObject({ iam_all: false, pass_role: true, create_access_key: false });
    const some = only(holds("role", [but("Allow", "iam:*", iam("role/*"))]), "PRIVESC");
    expect(some.facts).toMatchObject({ iam_all: false, pass_role: false, create_access_key: true });
    expect(holds("role", [but("Allow", "iam:*", iam("*"))])).toEqual([]);
  });

  it("finds the way to lift a limit only where the limit leaves the principal itself", () => {
    const lifted = (deny: Statement) => both(everything, deny).map((f) => codesOf(f).includes("PRIVESC"));
    expect(lifted(but("Deny", "*", iam("role/other")))).toEqual([false, false]);
    expect(lifted(but("Deny", "*", own.role))).toEqual([true, true]);
    // A pattern may name it.
    expect(lifted(but("Deny", "*", iam("role/work*")))).toEqual([true, true]);
    expect(lifted(but("Deny", "*", iam("role/work*", OTHER_ACCOUNT)))).toEqual([false, false]);
  });

  describe.each([
    ["role", "iam:PutRolePolicy", "user"],
    ["role", "iam:AttachRolePolicy", "user"],
    ["user", "iam:PutUserPolicy", "role"],
    ["user", "iam:AttachUserPolicy", "role"],
  ] as const)("a %s that may call %s on itself", (kind, action, otherKind) => {
    const me = own[kind];
    const every = iam(`${kind}/*`);
    const other = iam(`${kind}/other`);
    const reads = on("Allow", "s3:GetObject", "*");
    const mine = on("Allow", action, me);
    const raised = [["PRIVESC", "self", "high"]];

    it("is held to what its boundary leaves out", () => {
      for (const [left, stays] of [
        [every, false],
        [me, false],
        [[other, me], false],
        [iam("*"), false],
        [other, true],
        [iam(`${otherKind}/*`), true],
        [iam(`${kind}/*`, OTHER_ACCOUNT), true],
        [keys("*"), true],
        // A pattern may name it, and may not.
        [iam(`${kind}/work*`), true],
      ] as const) {
        const cap = but("Allow", action, [left].flat());
        expect(read(holds(kind, [mine], [cap, reads])), JSON.stringify(left)).toEqual(stays ? raised : []);
      }
    });

    it("is held to what the grant leaves out", () => {
      const under = (left: string | string[]) => read(holds(kind, [but("Allow", action, left)], [mine, reads]));
      expect(under(every)).toEqual([]);
      expect(under([other, me])).toEqual([]);
      expect(under(other)).toEqual(raised);
      expect(read(holds(kind, [but("Allow", action, every)]))).toEqual([]);
    });

    it("is stopped by a Deny that leaves out only others, and not by one that leaves it out", () => {
      for (const [left, stays] of [
        [other, false],
        [iam(`${otherKind}/*`), false],
        [iam(`${kind}/*`, OTHER_ACCOUNT), false],
        [keys("us-east-1"), false],
        ["arn:aws:s3:::site/*", false],
        [me, true],
        [[other, me], true],
        [every, true],
        [iam(`${kind}/work*`), true],
      ] as const) {
        const deny = but("Deny", action, [left].flat());
        const name = JSON.stringify(left);
        expect(read(holds(kind, [mine, deny])), name).toEqual(stays ? raised : []);
        expect(read(holds(kind, [mine], [mine, reads, deny])), name).toEqual(stays ? raised : []);
      }
    });

    it("is raised by a grant on everything where a Deny leaves it alone", () => {
      const wide = on("Allow", action, "*");
      expect(read(holds(kind, [wide, but("Deny", action, me)]))).toEqual(raised);
      expect(read(holds(kind, [wide, but("Deny", action, other)]))).toEqual([]);
      expect(read(holds(kind, [wide, but("Deny", action, iam(`${kind}/app-*`))]))).toEqual([]);
    });

    it("lets a saved Deny prove nothing, and a saved boundary stand, without the newer fields", () => {
      const saved = (...statements: Statement[]) =>
        JSON.parse(
          JSON.stringify(policy(...statements), (k, v) =>
            /^(?:Not)?Resource(?:Every|Some|Self)$/.test(k) ? undefined : v,
          ),
        );
      const make = kind === "role" ? roleRecord : userRecord;
      const beside = make("worker", { inline: [saved(mine, but("Deny", action, other))] });
      expect(read(run([beside]).findings)).toEqual(raised);
      const capped = (left: string) =>
        read(
          run([
            make("worker", { inline: [saved(mine)], boundary: CAP }),
            managedPolicyRecord(CAP, saved(but("Allow", action, left), reads)),
          ]).findings,
        );
      expect(capped(every)).toEqual(raised);
      // Its own ARN was always kept.
      expect(capped(me)).toEqual([]);
    });
  });

  it("knows the user a NotResource leaves out through the variable for their name", () => {
    const named = iam(`user/\${aws:username}`);
    const mine = on("Allow", "iam:PutUserPolicy", own.user);
    const reads = on("Allow", "s3:GetObject", "*");
    expect(holds("user", [mine], [but("Allow", "iam:PutUserPolicy", named), reads])).toEqual([]);
    expect(codesOf(holds("user", [mine, but("Deny", "iam:*", named)]))).toEqual(["PRIVESC"]);
    expect(holds("user", [mine, but("Deny", "iam:*", iam(`user/\${aws:username}`, OTHER_ACCOUNT))])).toEqual([]);
  });

  describe("the variable for the caller's name, by the policy's version and the user's path", () => {
    const PUT = "iam:PutUserPolicy";
    const named = iam(`user/\${aws:username}`);
    const anyPath = iam(`user/*\${aws:username}`);
    const reads = on("Allow", "s3:GetObject", "*");
    const raised = [["PRIVESC", "self", "high"]];
    const versions = ["2012-10-17", "2008-10-17", undefined] as const;
    const CURRENT = versions[0];
    const ROOT = "fixture-operator";
    const PATHED = "teams/fixture-operator";
    type Edit = (r: EvidenceRecord) => EvidenceRecord;
    const judge = (name: string, version: string | undefined, grants: Statement[], cap?: Statement[], edit?: Edit) => {
      const inline = [versioned(version, ...grants)];
      const r = userRecord(name, { inline, ...(cap && { boundary: CAP }) });
      const all = [r, ...(cap ? [managedPolicyRecord(CAP, policy(...cap))] : [])];
      return read(run(edit ? all.map(edit) : all).findings);
    };
    const itself = (name: string) => on("Allow", PUT, iam(`user/${name}`));
    const under = (name: string, version: string | undefined, left: string, edit?: Edit) =>
      judge(name, version, [but("Allow", PUT, left)], [itself(name), reads], edit);

    it("leaves out of a grant only the user whose ARN it makes", () => {
      expect(under(ROOT, CURRENT, named)).toEqual([]);
      expect(under(PATHED, CURRENT, named)).toEqual(raised);
      expect(under(ROOT, CURRENT, anyPath)).toEqual([]);
      expect(under(PATHED, CURRENT, anyPath)).toEqual([]);
      // Another variable is not known here, and stands for nobody in particular.
      expect(under(ROOT, CURRENT, iam(`user/\${aws:userid}`))).toEqual(raised);
    });

    it.each(["2008-10-17", undefined])("leaves nobody out of a grant at version %s", (version) => {
      for (const name of [ROOT, PATHED])
        for (const left of [named, anyPath]) expect(under(name, version, left), `${name} ${left}`).toEqual(raised);
    });

    it("spares from a Deny only the user whose ARN it makes, at a version that reads it", () => {
      for (const version of versions)
        for (const [name, left, spared] of [
          [ROOT, named, true],
          [PATHED, named, false],
          [ROOT, anyPath, true],
          [PATHED, anyPath, true],
        ] as const) {
          const want = spared && version === CURRENT ? raised : [];
          const why = `${version} ${name} ${left}`;
          expect(judge(name, version, [itself(name), but("Deny", PUT, left)]), why).toEqual(want);
          expect(judge(name, version, [on("Allow", PUT, "*"), but("Deny", PUT, left)]), why).toEqual(want);
        }
    });

    it("grants only the user whose ARN it makes, at a version that reads it", () => {
      for (const version of versions) {
        const want = version === CURRENT ? raised : [];
        expect(judge(ROOT, version, [on("Allow", PUT, named)]), String(version)).toEqual(want);
        expect(judge(PATHED, version, [on("Allow", PUT, anyPath)]), String(version)).toEqual(want);
        expect(judge(PATHED, version, [on("Allow", PUT, named)]), String(version)).toEqual([]);
      }
    });

    it("keeps the grant where a record does not say what the path or the version is", () => {
      const pathless: Edit = (r) => {
        const { AtRootPath: _, ...volatile } = r.volatile;
        return { ...r, volatile };
      };
      const without =
        (keys: RegExp): Edit =>
        (r) =>
          pathless({
            ...r,
            material: JSON.parse(JSON.stringify(r.material, (k, v) => (keys.test(k) ? undefined : v))),
          });
      const v010 = without(/^(?:Not)?Resource(?:Every|Some|Self)$/);
      const unstated = without(/^self_path$/);
      for (const name of [ROOT, PATHED]) {
        for (const edit of [pathless, unstated, v010]) {
          expect(under(name, CURRENT, named, edit), name).toEqual(raised);
          // Nor does a Deny that may leave the user out take the grant back.
          expect(judge(name, CURRENT, [itself(name), but("Deny", PUT, named)], undefined, edit), name).toEqual(raised);
        }
        for (const version of versions) expect(under(name, version, named, v010), String(version)).toEqual(raised);
      }
      // A version this does not know may read the variable and may not.
      expect(under(ROOT, "2030-01-01", named)).toEqual(raised);
      expect(judge(ROOT, "2030-01-01", [itself(ROOT), but("Deny", PUT, named)])).toEqual(raised);
    });
  });

  describe("a Deny beside an administrator grant, by the resources its actions are for", () => {
    const every = (kind: string) => `arn:aws:iam::*:${kind}/*`;
    const PUT = "iam:PutRolePolicy";
    const MAIN = ["role", "user", "group", "policy"].map(every);
    const ADMIN = ["WILDCARD_ADMIN"];
    const tiers = (grants: Statement[], cap?: Statement[]) => {
      const r = roleRecord("worker", {
        trust: LAMBDA_TRUST,
        inline: [policy(...grants)],
        ...(cap && { boundary: CAP }),
      });
      const evidence = [r, ...(cap ? [managedPolicyRecord(CAP, policy(...cap))] : [])];
      const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence })));
      return privilegeOf(ctx, buildIamIndex(ctx), r).tier;
    };
    const tierOfBoth = (deny: Statement) => [tiers([everything, deny]), tiers([everything], [everything, deny])];

    it.each([
      ["leaves out every role its action is for", but("Deny", PUT, every("role"))],
      ["is of every action a pattern names on roles", but("Deny", "iam:PutRole*", every("role"))],
      [
        "leaves out both kinds its actions are for",
        but("Deny", [PUT, "iam:PutUserPolicy"], [every("role"), every("user")]),
      ],
      ["names a kind its action is not for", on("Deny", PUT, every("user"))],
      ["is of an action on no resource, on an ARN", on("Deny", "iam:ListUsers", every("user"))],
      ["is of an action on no resource, and leaves out the four main kinds", but("Deny", "iam:ListUsers", MAIN)],
      ["names a lesser kind its action is not for", on("Deny", PUT, every("instance-profile"))],
      [
        "names some instance profiles",
        on("Deny", "iam:CreateInstanceProfile", "arn:aws:iam::*:instance-profile/app-*"),
      ],
      ["leaves out every instance profile", but("Deny", "iam:CreateInstanceProfile", every("instance-profile"))],
      ["leaves out all of IAM", but("Deny", "iam:*", "arn:aws:iam::*:*")],
    ])("keeps the administrator where it %s", (_, deny) => {
      for (const found of both(everything, deny)) expect(codesOf(found)).toEqual(ADMIN);
      expect(tierOfBoth(deny)).toEqual(["admin", "admin"]);
    });

    it.each([
      ["leaves out the users, of an action on roles", but("Deny", PUT, every("user"))],
      ["leaves out some roles", but("Deny", PUT, "arn:aws:iam::*:role/safe-*")],
      ["leaves out the roles of another account", but("Deny", PUT, iam("role/*", OTHER_ACCOUNT))],
      ["leaves out one kind of two", but("Deny", [PUT, "iam:PutUserPolicy"], every("role"))],
      ["is of all but some actions", { Effect: "Deny", NotAction: PUT, NotResource: every("role") }],
      ["is of an action on no resource", but("Deny", "iam:ListUsers", every("role"))],
      [
        "leaves out the roles, of an action on instance profiles",
        but("Deny", "iam:CreateInstanceProfile", every("role")),
      ],
      ["names every role", on("Deny", PUT, every("role"))],
      [
        "names all of IAM, of an action on instance profiles",
        on("Deny", "iam:CreateInstanceProfile", "arn:aws:iam::*:*"),
      ],
      ["names everything", on("Deny", PUT, "*")],
      ["names every instance profile", on("Deny", "iam:CreateInstanceProfile", every("instance-profile"))],
      ["names every MFA device", on("Deny", "iam:CreateVirtualMFADevice", every("mfa"))],
      ["names every SAML provider", on("Deny", "iam:CreateSAMLProvider", every("saml-provider"))],
      ["names every OIDC provider", on("Deny", "iam:CreateOpenIDConnectProvider", every("oidc-provider"))],
      ["names every server certificate", on("Deny", "iam:UploadServerCertificate", every("server-certificate"))],
      ["is of every action, on the instance profiles", on("Deny", "iam:*", every("instance-profile"))],
      ["leaves out the four main kinds, of every action", but("Deny", "*", MAIN)],
    ])("takes from the administrator where it %s", (_, deny) => {
      for (const found of both(everything, deny)) expect(codesOf(found)).not.toContain("WILDCARD_ADMIN");
      expect(tierOfBoth(deny)).toEqual(["privesc", "privesc"]);
    });

    it.each(MINOR_KINDS)(
      "reads a grant or a boundary that leaves out every %s as one beside a Deny of them",
      (kind) => {
        const [lesser, main] = [every(kind.replace("iam:", "")), every("role")];
        for (const action of ["*", "iam:*"]) {
          const [all, left] = [on("Allow", action, "*"), but("Allow", action, lesser)];
          const beside = [all, on("Deny", action, lesser)];
          for (const statements of [[left], beside]) {
            expect(tiers(statements), action).toBe("privesc");
            expect(tiers(statements, [everything]), action).toBe("privesc");
            expect(tiers([all], statements), action).toBe("privesc");
          }
          for (const [one, other] of [
            [holds("role", [left]), holds("role", beside)],
            [holds("role", [all], [left]), holds("role", [all], beside)],
          ] as const) {
            expect(codesOf(one)).not.toContain("WILDCARD_ADMIN");
            expect(read(one)).toEqual(read(other));
            // The role may delete a Deny of its own, and cannot what its grant leaves out.
            const { guard_removal: _, ...facts } = only(other, "PRIVESC").facts;
            expect(only(one, "PRIVESC").facts).toMatchObject(facts);
          }
        }
        // Those of another account, one of them, and what a second grant gives back leave the administrator.
        const others = `arn:aws:iam::${OTHER_ACCOUNT}:${kind.replace("iam:", "")}/*`;
        for (const whole of [
          [but("Allow", "*", others)],
          [but("Allow", "*", lesser.replace("*", ACCOUNT).replace("/*", "/app"))],
          [but("Allow", "*", lesser), but("Allow", "*", main)],
        ]) {
          expect(tiers(whole)).toBe("admin");
          expect(tiers([everything], whole)).toBe("admin");
        }
      },
    );

    it("reads a grant of a whole service the same", () => {
      const broad = (...grants: Statement[]) =>
        codesOf(run([roleRecord("worker", { inline: [policy(...grants)], lastUsed: RECENT_USED })]).findings);
      const all = on("Allow", "lambda:*", "*");
      const root = ["ACCOUNT_ROOT_ADMIN"];
      const functions = "arn:aws:lambda:*:*:function:app";
      expect(broad(all)).toEqual(root);
      expect(broad(all, but("Deny", "lambda:DeleteLayerVersion", "arn:aws:lambda:*:*:layer:*"))).toEqual(root);
      expect(broad(all, but("Deny", "lambda:*", functions))).toEqual([]);
      expect(broad(all, but("Deny", "lambda:CreateFunction", functions))).toEqual([]);
    });
  });
});

describe("V-010 standing admin / privesc", () => {
  it("report broad root-trusted roles without treating them as external", () => {
    const bootstrap = roleRecord("bootstrap", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED });
    const exporter = roleRecord("exporter", {
      trust: trust({ accounts: [ACCOUNT], condition: MFA_CONDITION }),
      inline: [doc(statement(["ec2:*"]))],
      lastUsed: RECENT_USED,
    });
    const rows = run([bootstrap, exporter]).findings;
    expect(codesOf(rows)).toEqual(["ACCOUNT_ROOT_ADMIN", "ACCOUNT_ROOT_ADMIN"]);
    expect(rows.every((f) => f.severity.assigned === "low" && !f.exposure.external_principal)).toBe(true);
    expect(rows.map((f) => f.evidence[0]?.ref).sort()).toEqual([bootstrap.eid, exporter.eid].sort());
    expect(rows.map((f) => f.facts.account_root_trust).sort()).toEqual(["conditioned", "unconditioned"]);
  });

  it("carries the role's own-account root trust on its standing-admin row, beside the grant that grades it", () => {
    const admin = (name: string, accounts: string[]) =>
      roleRecord(name, {
        trust: trust({ accounts }),
        inline: [doc(statement(["*"]))],
        lastUsed: RECENT_USED,
      });
    const rooted = only(run([admin("break-glass", [ACCOUNT])]).findings, "WILDCARD_ADMIN");
    expect(rooted.severity.assigned).toBe("high");
    expect(rooted.facts).toMatchObject({ account_root_trust: "unconditioned", inline_grants: 1, group_grants: 0 });
    const service = run(standingAdminEstate().evidence).findings.filter((f) => f.facts.code === "WILDCARD_ADMIN");
    expect(service.map((f) => f.facts.account_root_trust)).toEqual(["none"]);
  });

  it("exposes a standing group grant on an active user key", () => {
    const user = userRecord("console-admin", {
      console: true,
      mfa: true,
      groups: ["admins"],
      passwordLastUsed: RECENT_USED,
    });
    const group = groupRecord("admins", { attached: [ADMIN_ARN] });
    const key = accessKeyRecordFor("AKIAV010ADM000000001", "console-admin", "Active", RECENT_USED);
    const finding = only(run([user, group, key]).findings, "ADMIN_MANAGED");
    expect(finding.facts).toMatchObject({ group_grants: 1, active_keys: 1 });
    expect(finding.evidence.map((c) => c.ref)).toEqual(expect.arrayContaining([user.eid, group.eid, key.eid]));
  });
  it("flags a hand-written *:* on a service role, cites the inline document and pins the band at HIGH", () => {
    const out = run(standingAdminEstate().evidence);
    const f = only(out.findings, "WILDCARD_ADMIN");
    expect(f).toMatchObject({
      rule_id: "V-010",
      mode: "state",
      region: "global",
      title: TITLES.WILDCARD_ADMIN,
      severity: { floor: "high", ceiling: "high", assigned: "high" },
      remediation_template: "R-08",
      exposure: { internet: false, external_principal: false },
    });
    expect(f.facts).toMatchObject({
      principal: "role",
      shape: "service",
      trust_service: true,
      instance_profile: true,
      last_use: "recent",
      granting_documents: 1,
      inline_grants: 1,
      boundary: false,
      conditioned_statements: 0,
    });
    expect(Number(f.facts.blast_radius)).toBeGreaterThanOrEqual(100);
    const role = out.findings.length > 0 ? f.evidence[0] : undefined;
    expect(role?.fields).toEqual([
      "material.AssumeRolePolicyDocument",
      "material.InstanceProfileList",
      "material.RolePolicyList[0].PolicyDocument",
    ]);
    expect(f.resources[0]?.asset_class).toBe("identity");
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(V010.fingerprint(f)).toBe(f.fingerprint);
  });

  // AWS attaches its own policy to a service-linked role and only that service can assume it: no grant the
  // account made or can revoke, so V-010 has nothing to say about it (V-041 still reports its idleness).
  it("leaves a service-linked role alone, whatever AWS attached to it", () => {
    const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
    const base = roleRecord("AWSServiceRoleForExample", {
      trust: OIDC_TRUST,
      attached: [ADMIN_ARN],
      lastUsed: STALE_USED,
    });
    const slr = { ...base, material: { ...(base.material as Record<string, unknown>), RoleClass: "service_linked" } };
    expect(run([slr, admin]).findings).toEqual([]);
    const customer = roleRecord("example", { trust: OIDC_TRUST, attached: [ADMIN_ARN], lastUsed: STALE_USED });
    expect(codesOf(run([customer, admin]).findings)).toContain("ADMIN_MANAGED");
  });

  it("AdministratorAccess: a programmatic user is reported through the policy document, an active human is not, a stale human is, an absent document is decided by the AWS-owned ARN", () => {
    const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
    const svc = run([
      userRecord("svc", { attached: [ADMIN_ARN] }),
      accessKeyRecordFor("AKIAV010SVC000000001", "svc", "Active", RECENT_USED),
      admin,
    ]);
    // The same user with an MFA device is a person working from the CLI, not a workload: an active human's
    // AWS-managed grant is not reported, and an idle one is reported as idle, never as a service principal.
    const cli = run([
      userRecord("cli", { attached: [ADMIN_ARN], mfa: true }),
      accessKeyRecordFor("AKIAV010CLI000000001", "cli", "Active", RECENT_USED),
      admin,
    ]);
    expect(codesOf(cli.findings)).not.toContain("ADMIN_MANAGED");
    const idleCli = run([
      userRecord("cli", { attached: [ADMIN_ARN], mfa: true }),
      accessKeyRecordFor("AKIAV010CLI000000001", "cli", "Active", STALE_USED),
      admin,
    ]);
    expect(only(idleCli.findings, "ADMIN_MANAGED").facts).toMatchObject({ shape: "human", console: false, mfa: true });
    expect(only(idleCli.findings, "ADMIN_MANAGED").title).toBe(
      "Administrator-equivalent AWS-managed policy on a principal without recent use",
    );
    // A live user record carries no LoginProfile (the authorization details call returns none); the credential
    // report row is what says a console password exists, and it makes the user a person just the same.
    const reported = run([
      userRecord("dana", { attached: [ADMIN_ARN] }),
      reportRow("dana", { passwordLastUsed: RECENT_USED }),
      admin,
    ]);
    expect(codesOf(reported.findings)).not.toContain("ADMIN_MANAGED");
    const f = only(svc.findings, "ADMIN_MANAGED");
    // The title says which of the two reasons it is: a service user in daily use is not "without recent use".
    expect(f.title).toBe("Administrator-equivalent AWS-managed policy on a service principal");
    expect(f.facts).toMatchObject({
      principal: "user",
      shape: "service",
      console: false,
      active_keys: 1,
      aws_managed_grants: 1,
      admin_by_arn: false,
      last_use: "recent",
    });
    expect(f.evidence.map((c) => c.ref)).toContain(admin.eid);
    expect(f.evidence.find((c) => c.ref === admin.eid)?.fields).toEqual([
      "material.DefaultVersionId",
      "material.PolicyVersionList[0].Document",
    ]);

    const human = run([
      userRecord("ops", { console: true, mfa: true, attached: [ADMIN_ARN], passwordLastUsed: RECENT_USED }),
      admin,
    ]);
    expect(human.findings).toEqual([]);
    const humanRole = run([
      roleRecord("ops-admin", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED }),
      admin,
    ]);
    expect(humanRole.findings).toHaveLength(1);
    const root = only(humanRole.findings, "ACCOUNT_ROOT_ADMIN");
    expect(root.severity.assigned).toBe("low");
    expect(root.facts.account_root_trust).toBe("unconditioned");

    const stale = run([
      roleRecord("old-admin", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: STALE_USED }),
      admin,
    ]);
    expect(only(stale.findings, "ADMIN_MANAGED").facts).toMatchObject({
      shape: "human",
      last_use: "stale",
      last_used_days: 130,
    });
    const never = run([roleRecord("never-admin", { trust: HUMAN_TRUST, attached: [IAM_FULL_ARN], lastUsed: null })]);
    expect(only(never.findings, "ADMIN_MANAGED").facts).toMatchObject({
      last_use: "never",
      admin_by_arn: true,
      aws_managed_grants: 1,
    });
    expect(only(never.findings, "ADMIN_MANAGED").facts.last_used_days).toBeUndefined();

    const young = run([
      roleRecord("fresh", {
        trust: HUMAN_TRUST,
        attached: [ADMIN_ARN],
        lastUsed: null,
        created: "2026-09-01T00:00:00Z",
      }),
      admin,
    ]);
    expect(codesOf(young.findings)).toEqual(["ACCOUNT_ROOT_ADMIN"]);
    expect(young.findings[0]?.severity.assigned).toBe("low");
  });

  it("reads a user's last use from the password, its keys and the credential report", () => {
    const admin = managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC);
    const byKey = run([
      userRecord("k", { console: true, attached: [ADMIN_ARN] }),
      accessKeyRecordFor("AKIAV010K00000000001", "k", "Active", RECENT_USED),
      admin,
    ]);
    expect(byKey.findings).toEqual([]);
    const byReport = run([
      userRecord("r", { console: true, attached: [ADMIN_ARN] }),
      reportRow("r", { key2LastUsed: RECENT_USED }),
      admin,
    ]);
    expect(byReport.findings).toEqual([]);
    const staleUser = run([
      userRecord("s", { console: true, attached: [ADMIN_ARN], passwordLastUsed: STALE_USED }),
      reportRow("s", { key1LastUsed: STALE_USED }),
      admin,
    ]);
    expect(only(staleUser.findings, "ADMIN_MANAGED").facts).toMatchObject({ shape: "human", last_use: "stale" });
    expect(only(staleUser.findings, "ADMIN_MANAGED").title).toBe(
      "Administrator-equivalent AWS-managed policy on a principal without recent use",
    );
    const edge = new Date(Date.parse("2026-09-08T06:00:00Z") - STALE_DAYS * 86_400_000).toISOString();
    const atThreshold = run([roleRecord("edge", { trust: HUMAN_TRUST, attached: [ADMIN_ARN], lastUsed: edge }), admin]);
    expect(only(atThreshold.findings, "ADMIN_MANAGED").facts.last_used_days).toBe(STALE_DAYS);
  });

  it("NotAction: a hand-written NotAction that leaves IAM open is standing admin; PowerUser-shaped documents are not, but grant kms and reads on a workload", () => {
    const custom = run([
      roleRecord("nearly", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["s3:*"], { not: true }))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(only(custom.findings, "NOTACTION_ADMIN").title).toBe(TITLES.NOTACTION_ADMIN);
    expect(codesOf(custom.findings)).toEqual(["NOTACTION_ADMIN"]);

    const power = managedPolicyRecord(POWER_USER_ARN, POWER_USER_DOC);
    const dev = run([
      roleRecord("developer", { trust: HUMAN_TRUST, attached: [POWER_USER_ARN], lastUsed: RECENT_USED }),
      power,
    ]);
    expect(dev.findings).toEqual([]);
    const fn = run([
      roleRecord("fn", { trust: LAMBDA_TRUST, attached: [POWER_USER_ARN], lastUsed: RECENT_USED }),
      power,
    ]);
    expect(codesOf(fn.findings)).toEqual(["KMS_STAR", "WORKLOAD_READ"]);
    expect(only(fn.findings, "WORKLOAD_READ").facts).toMatchObject({
      secret_read: true,
      s3_get_object: true,
      sts_assume_role: true,
      aws_managed_grants: 1,
      trust_service: true,
    });
    // The same NotAction document hand-written on a human counts: kms:* and nothing else (no workload shape).
    const handWritten = run([
      roleRecord("dev2", { trust: HUMAN_TRUST, inline: [POWER_USER_DOC], lastUsed: RECENT_USED }),
    ]);
    expect(codesOf(handWritten.findings)).toEqual(["KMS_STAR"]);
  });

  it("privesc: PassRole with CreateFunction and a combo action on a CI role; iam:* on a human covers every combo; self-scoped and pattern resources never count", () => {
    const out = run(privescEstate().evidence);
    const ci = out.findings.filter((f) => f.facts.trust_oidc === true);
    expect(codesOf(ci)).toEqual(["KMS_STAR", "PRIVESC", "WORKLOAD_READ"]);
    const privesc = only(ci, "PRIVESC");
    expect(privesc.facts).toMatchObject({
      pass_role: true,
      pass_role_create_function: true,
      pass_role_run_instances: false,
      create_policy_version: true,
      set_default_policy_version: false,
      create_access_key: false,
      iam_all: false,
      combo_actions: 1,
      customer_grants: 1,
      conditioned_statements: 1,
    });
    expect(only(ci, "WORKLOAD_READ").facts).toMatchObject({
      secret_read: true,
      s3_get_object: false,
      sts_assume_role: false,
    });

    const iamAll = run([
      roleRecord("iam-admin", { trust: HUMAN_TRUST, inline: [doc(statement(["iam:*"]))], lastUsed: RECENT_USED }),
    ]);
    const f = only(iamAll.findings, "PRIVESC");
    expect(f.facts).toMatchObject({
      iam_all: true,
      pass_role: true,
      combo_actions: 14,
      add_user_to_group: true,
      update_assume_role_policy: true,
    });
    expect(codesOf(iamAll.findings)).toEqual(["PRIVESC"]);

    const pattern = run([
      roleRecord("pat", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["iam:Pass*", "IAM:createaccesskey"]))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(only(pattern.findings, "PRIVESC").facts).toMatchObject({
      pass_role: true,
      create_access_key: true,
      combo_actions: 1,
    });

    const scoped = run([
      roleRecord("self", {
        trust: HUMAN_TRUST,
        inline: [
          doc(
            statement(["iam:CreateAccessKey", "iam:PutUserPolicy"], {
              resources: [h(`arn:aws:iam::${ACCOUNT}:user/self`)],
            }),
            statement(["iam:PassRole"], { resources: [`wild:${h(`arn:aws:iam::${ACCOUNT}:role/app-*`)}`] }),
            statement(["iam:AttachUserPolicy"], { notResources: [h(`arn:aws:iam::${ACCOUNT}:user/root-like`)] }),
          ),
        ],
        lastUsed: RECENT_USED,
      }),
    ]);
    // NotResource in an Allow is *-equivalent; the hashed and pattern resources are not.
    expect(only(scoped.findings, "PRIVESC").facts).toMatchObject({
      attach_user_policy: true,
      create_access_key: false,
      put_user_policy: false,
      pass_role: false,
    });
  });

  it("reports a wide-conditioned PassRole as privesc one band lower, and each added combo action at high", () => {
    const conditioned = run([
      roleRecord("wide-ip-pass", {
        trust: HUMAN_TRUST,
        inline: [
          doc(
            statement(["iam:PassRole"], {
              condition: [{ op: "IpAddress", key: "aws:SourceIp", values: [h("198.51.100.0/24")] }],
            }),
          ),
        ],
        lastUsed: RECENT_USED,
      }),
    ]);
    const f = only(conditioned.findings, "PRIVESC");
    expect(f.severity.assigned).toBe("medium");
    expect(f.facts).toMatchObject({ conditioned_privesc: true });
    for (const action of ["iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:CreateRole", "iam:CreateLoginProfile"]) {
      const out = run([
        roleRecord(`combo-${action}`, {
          trust: HUMAN_TRUST,
          inline: [doc(statement([action]))],
          lastUsed: RECENT_USED,
        }),
      ]);
      expect(only(out.findings, "PRIVESC").severity.assigned, action).toBe("high");
    }
    const groupCombo = run([
      roleRecord("group-combo", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["iam:PutGroupPolicy"]))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(only(groupCombo.findings, "PRIVESC").facts).toMatchObject({ put_group_policy: true });
  });

  it("reports only the surviving actions of an IAM grant", () => {
    const role = roleRecord("filtered", {
      trust: HUMAN_TRUST,
      inline: [doc(statement(["iam:*"])), doc(statement(["IAM:Pass*", "iAm:Put?olePolicy"], { effect: "Deny" }))],
    });
    expect(only(run([role]).findings, "PRIVESC").facts).toMatchObject({
      iam_all: false,
      pass_role: false,
      put_role_policy: false,
      attach_role_policy: true,
      combo_actions: 13,
    });
    for (const action of ["*", "*:*"]) {
      const filtered = roleRecord("filtered-all", {
        trust: HUMAN_TRUST,
        inline: [doc(statement([action]), statement(["iam:*"], { effect: "Deny" }))],
      });
      expect(codesOf(run([filtered]).findings)).toEqual(["KMS_STAR"]);
    }
  });

  it("matches each conditioned grant to its own boundary action and keeps wildcard grants quiet", () => {
    const boundary = customerPolicyArn("one-action");
    const cap = managedPolicyRecord(boundary, doc(statement(["iam:PutRolePolicy"])));
    const role = (action: string) =>
      roleRecord("conditioned", {
        trust: HUMAN_TRUST,
        boundary,
        inline: [doc(statement([action], { condition: MFA_CONDITION }))],
      });
    for (const action of ["iam:PassRole", "*", "*:*"]) {
      expect(run([role(action), cap]).findings, action).toEqual([]);
    }
    expect(only(run([role("iam:PutRolePolicy"), cap]).findings, "PRIVESC").severity.assigned).toBe("medium");
    const blocked = roleRecord("blocked", {
      trust: HUMAN_TRUST,
      inline: [
        doc(
          statement(["iam:CreateRole"], { condition: MFA_CONDITION }),
          statement(["IAM:Create*"], { effect: "Deny" }),
        ),
      ],
    });
    expect(run([blocked]).findings).toEqual([]);
  });

  it("drops a conditioned grant that a Deny on every resource it could reach takes back", () => {
    const wideIp = [{ op: "IpAddress", key: "aws:SourceIp", values: [h("198.51.100.0/24")] }];
    const roles = (account: string, name = "*") => `arn:aws:iam::${account}:role/${name}`;
    const held = (action: string, denied: string, Condition?: Record<string, unknown>) => {
      const deny = normalisePolicyDocument(
        JSON.stringify({ Statement: [{ Effect: "Deny", Action: "iam:PassRole", Resource: denied, Condition }] }),
        "Policy",
        h,
      );
      if (deny === null) throw new Error("policy expected");
      const inline = [doc(statement([action], { condition: wideIp })), deny.policy];
      return codesOf(run([roleRecord("conditioned", { trust: HUMAN_TRUST, inline })]).findings);
    };
    for (const all of ["*", roles(ACCOUNT), roles("*")]) expect(held("iam:PassRole", all), all).toEqual([]);
    for (const some of [roles(OTHER_ACCOUNT), roles(ACCOUNT, "app-*"), `arn:aws:iam::${ACCOUNT}:user/*`])
      expect(held("iam:PassRole", some), some).toEqual(["PRIVESC"]);
    expect(held("iam:PassRole", roles(ACCOUNT), { Bool: { "aws:ViaAWSService": "false" } })).toEqual(["PRIVESC"]);
    // Another action of the same grant is left.
    expect(held("iam:*", roles(ACCOUNT))).toEqual(["PRIVESC"]);
  });

  it("kms:* on * is its own finding; a conditioned or partial kms grant is not", () => {
    const star = run([
      roleRecord("crypto", { trust: HUMAN_TRUST, inline: [doc(statement(["kms:*"]))], lastUsed: RECENT_USED }),
    ]);
    expect(codesOf(star.findings)).toEqual(["KMS_STAR"]);
    expect(only(star.findings, "KMS_STAR").title).toBe(TITLES.KMS_STAR);
    const partial = run([
      roleRecord("crypto2", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["kms:Decrypt", "kms:Encrypt"]), statement(["kms:*"], { condition: MFA_CONDITION }))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(partial.findings).toEqual([]);
  });

  it("workload reads: a role becomes a workload through a nodegroup or pod-identity join and the join is cited; a human role with the same grant is silent", () => {
    const s3 = managedPolicyRecord(S3_READ_ARN, S3_READ_DOC);
    const humanShaped = roleRecord("reader", { trust: HUMAN_TRUST, attached: [S3_READ_ARN], lastUsed: RECENT_USED });
    expect(run([humanShaped, s3]).findings).toEqual([]);
    const ng = nodegroupRecord("workers", "reader");
    const viaNodegroup = run([humanShaped, s3, ng]);
    const f = only(viaNodegroup.findings, "WORKLOAD_READ");
    expect(f.facts).toMatchObject({
      shape: "service",
      nodegroup_role: true,
      pod_identity: false,
      s3_get_object: true,
      eks_observed: true,
    });
    expect(f.evidence.find((c) => c.ref === ng.eid)?.fields).toEqual(["material.nodeRole_h"]);
    const pi = podIdentityRecord("app", "reader");
    const viaPod = run([humanShaped, s3, pi]);
    expect(only(viaPod.findings, "WORKLOAD_READ").facts).toMatchObject({ pod_identity: true, nodegroup_role: false });
    // A programmatic user with the same grant is a workload principal too.
    const svc = run([userRecord("svc-reader", { attached: [S3_READ_ARN] }), s3]);
    expect(only(svc.findings, "WORKLOAD_READ").facts).toMatchObject({ principal: "user", shape: "service" });
  });

  it("a permissions boundary caps a grant only when its document is in the snapshot and does not permit it", () => {
    const readOnly = managedPolicyRecord(READ_ONLY_ARN, READ_ONLY_DOC);
    const cappedBy = (boundary: EvidenceRecord, inline = WILDCARD_ADMIN_DOC) =>
      run([
        roleRecord("bounded", { trust: EC2_TRUST, inline: [inline], boundary: READ_ONLY_ARN, lastUsed: RECENT_USED }),
        boundary,
      ]).findings;
    expect(cappedBy(managedPolicyRecord(READ_ONLY_ARN, LIST_ONLY_DOC))).toEqual([]);
    // One that lets every object be read leaves that of any action, as it does of the read alone.
    for (const grant of [WILDCARD_ADMIN_DOC, S3_READ_DOC])
      expect(codesOf(cappedBy(readOnly, grant))).toEqual(["WORKLOAD_READ"]);
    const unresolved = run([
      roleRecord("bounded", {
        trust: EC2_TRUST,
        inline: [WILDCARD_ADMIN_DOC],
        boundary: customerPolicyArn("missing"),
        lastUsed: RECENT_USED,
      }),
    ]);
    const f = only(unresolved.findings, "WILDCARD_ADMIN");
    expect(f.facts).toMatchObject({ boundary: true, boundary_unresolved: true });
    expect(f.coverage_note).toBe("permissions boundary document not in snapshot");
    const permissive = run([
      roleRecord("bounded", {
        trust: EC2_TRUST,
        inline: [WILDCARD_ADMIN_DOC],
        boundary: ADMIN_ARN,
        lastUsed: RECENT_USED,
      }),
      managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC),
      readOnly,
    ]);
    expect(only(permissive.findings, "WILDCARD_ADMIN").facts).toMatchObject({
      boundary: true,
      boundary_unresolved: false,
    });
    // A boundary permits per action: kms:* survives a boundary that allows kms:*, PassRole does not survive one that lacks iam.
    const kmsOnly = managedPolicyRecord(customerPolicyArn("kms-boundary"), doc(statement(["kms:*", "s3:*"])));
    const partial = run([
      roleRecord("partial", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["kms:*", "iam:PassRole"]))],
        boundary: customerPolicyArn("kms-boundary"),
        lastUsed: RECENT_USED,
      }),
      kmsOnly,
    ]);
    expect(codesOf(partial.findings)).toEqual(["KMS_STAR"]);
    expect(only(partial.findings, "KMS_STAR").evidence.map((c) => c.ref)).toContain(kmsOnly.eid);
  });

  it("conditioned, denied, trust-only and self-scoped statements produce nothing (negative estate)", () => {
    expect(run(cleanEstate().evidence).findings).toEqual([]);
  });

  it("an external trust marks exposure, an AWS-managed non-admin attachment on an active human stays quiet, an unresolved attachment is noted", () => {
    const ext = run([
      roleRecord("partner", { trust: EXTERNAL_TRUST, inline: [WILDCARD_ADMIN_DOC], lastUsed: RECENT_USED }),
    ]);
    const f = only(ext.findings, "WILDCARD_ADMIN");
    expect(f.exposure.external_principal).toBe(true);
    expect(f.facts).toMatchObject({ external_trust: true, shape: "human" });
    const noted = run([
      roleRecord("mixed", {
        trust: EC2_TRUST,
        inline: [WILDCARD_ADMIN_DOC],
        attached: [customerPolicyArn("gone")],
        lastUsed: RECENT_USED,
      }),
    ]);
    const g = only(noted.findings, "WILDCARD_ADMIN");
    expect(g.facts.unresolved_attachments).toBe(1);
    expect(g.coverage_note).toBe("attached policy document not in snapshot");
    const quiet = run([
      roleRecord("human", { trust: HUMAN_TRUST, attached: [S3_READ_ARN], lastUsed: RECENT_USED }),
      managedPolicyRecord(S3_READ_ARN, S3_READ_DOC),
    ]);
    expect(quiet.findings).toEqual([]);
  });

  it("a grant held only through a group is the user's: the clause a direct grant gets, the group cited, counted in group_grants", () => {
    const viaGroup = run([
      userRecord("svc-deploy", { groups: ["deployers"] }),
      groupRecord("deployers", { inline: [WILDCARD_ADMIN_DOC] }),
    ]);
    const direct = run([userRecord("svc-deploy", { inline: [WILDCARD_ADMIN_DOC] })]);
    const f = only(viaGroup.findings, "WILDCARD_ADMIN");
    const d = only(direct.findings, "WILDCARD_ADMIN");
    expect(codesOf(viaGroup.findings)).toEqual(["WILDCARD_ADMIN"]);
    expect([f.title, f.fingerprint, f.severity]).toEqual([d.title, d.fingerprint, d.severity]);
    expect(f.facts).toMatchObject({ groups: 1, groups_unobserved: 0, group_grants: 1, inline_grants: 1 });
    expect(d.facts).toMatchObject({ groups: 0, groups_unobserved: 0, group_grants: 0, inline_grants: 1 });
    expect(f.coverage_note).toBeUndefined();
    const group = groupRecord("deployers", { inline: [WILDCARD_ADMIN_DOC] });
    expect(f.evidence[0]?.fields).toEqual(["material.GroupList_h"]);
    expect(f.evidence.find((e) => e.ref === group.eid)?.fields).toEqual([
      "material.GroupName_h",
      "material.GroupPolicyList[0].PolicyDocument",
    ]);
    expect(f.resources.map((r) => r.type)).toContain("AWS::IAM::Group");

    // Attached documents come through the group the same way: the policy record, and the group's attachment list.
    const ops = customerPolicyArn("ops-admin");
    const attached = run([
      userRecord("svc-ops", { groups: ["ops"] }),
      groupRecord("ops", { attached: [ops, ADMIN_ARN] }),
      managedPolicyRecord(ops, doc(statement(["iam:*"]))),
    ]);
    expect(codesOf(attached.findings)).toEqual(["ADMIN_MANAGED", "PRIVESC"]);
    const privesc = only(attached.findings, "PRIVESC");
    expect(privesc.facts).toMatchObject({ iam_all: true, customer_grants: 1, group_grants: 1 });
    expect(privesc.evidence.find((e) => e.ref === groupRecord("ops").eid)?.fields).toEqual([
      "material.AttachedManagedPolicies",
      "material.GroupName_h",
    ]);
    // AdministratorAccess decides by ARN with its document absent; the group's attachment list is what is cited.
    const byArn = only(attached.findings, "ADMIN_MANAGED");
    expect(byArn.facts).toMatchObject({ admin_by_arn: true, aws_managed_grants: 1, group_grants: 1 });
    expect(byArn.evidence.map((e) => e.ref)).toEqual([userRecord("svc-ops").eid, groupRecord("ops").eid]);

    // The member's boundary caps what the group grants, and AWS-managed documents stay curated by the member's use.
    const capped = run([
      userRecord("bounded", { groups: ["deployers"], boundary: READ_ONLY_ARN }),
      groupRecord("deployers", { inline: [WILDCARD_ADMIN_DOC] }),
      managedPolicyRecord(READ_ONLY_ARN, LIST_ONLY_DOC),
    ]);
    expect(capped.findings).toEqual([]);
    const activeHuman = run([
      userRecord("alice", { console: true, mfa: true, groups: ["admins"], passwordLastUsed: RECENT_USED }),
      groupRecord("admins", { attached: [ADMIN_ARN] }),
    ]);
    expect(activeHuman.findings).toEqual([]);
    // A group of the same name in another account is another group.
    const foreign = run(
      [
        userRecord("svc-deploy", { groups: ["deployers"] }),
        groupRecord("deployers", { inline: [WILDCARD_ADMIN_DOC], account: OTHER_ACCOUNT }),
      ],
      { receipts: [...healthyReceipts(), receipt("iam", { account: OTHER_ACCOUNT })] },
    );
    expect(codesOf(foreign.findings)).toEqual(["GROUP_GRANTS_UNOBSERVED"]);
  });

  it("a group that was read and grants nothing a clause counts leaves no finding and no marker", () => {
    const out = run([
      userRecord("bob", { console: true, mfa: true, groups: ["readers"], passwordLastUsed: RECENT_USED }),
      groupRecord("readers", { attached: [READ_ONLY_ARN], inline: [S3_READ_DOC] }),
      managedPolicyRecord(READ_ONLY_ARN, READ_ONLY_DOC),
    ]);
    expect(out.findings).toEqual([]);
    expect(codesOf(run(standingAdminEstate().evidence).findings)).not.toContain("GROUP_GRANTS_UNOBSERVED");
    expect(run(cleanEstate().evidence).findings).toEqual([]);
  });

  it("a membership whose group record was not read leaves one UNOBSERVED marker per account, never a silent pass", () => {
    const out = run(groupUnreadEstate().evidence);
    const marker = only(out.findings, "GROUP_GRANTS_UNOBSERVED");
    expect(marker).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.GROUP_GRANTS_UNOBSERVED,
      coverage_note: "group-inherited grants unobserved (an iam.group record was not read this run)",
      facts: { users_in_groups: 1, cited_users: 1 },
      region: "global",
    });
    expect(marker.evidence[0]?.fields).toEqual(["material.GroupList_h"]);
    expect(V010.fingerprint(marker)).toBe(marker.fingerprint);
    // One group read and one not: the read one's grants are reported, the other still holds the marker.
    const half = run([
      userRecord("svc-deploy", { groups: ["deployers", "auditors"] }),
      groupRecord("deployers", { inline: [WILDCARD_ADMIN_DOC] }),
    ]);
    expect(codesOf(half.findings)).toEqual(["GROUP_GRANTS_UNOBSERVED", "WILDCARD_ADMIN"]);
    expect(only(half.findings, "WILDCARD_ADMIN").facts).toMatchObject({ groups: 2, groups_unobserved: 1 });
    const two = run(
      [
        userRecord("a", { console: true, groups: ["g1", "g2"], passwordLastUsed: RECENT_USED }),
        userRecord("b", { console: true, groups: ["g1"], passwordLastUsed: RECENT_USED }),
        userRecord("c", { console: true, groups: ["g1"], passwordLastUsed: RECENT_USED, account: OTHER_ACCOUNT }),
      ],
      { receipts: [...healthyReceipts(), receipt("iam", { account: OTHER_ACCOUNT })] },
    );
    const markers = two.findings.filter((f) => f.facts.code === "GROUP_GRANTS_UNOBSERVED");
    expect(markers.map((f) => [f.account, f.facts.users_in_groups])).toEqual([
      [ACCOUNT, 2],
      [OTHER_ACCOUNT, 1],
    ]);
    // A member's own findings carry the note as well.
    const member = run([userRecord("m", { groups: ["ops"], inline: [WILDCARD_ADMIN_DOC] })]);
    expect(only(member.findings, "WILDCARD_ADMIN").coverage_note).toBe(
      "group-inherited grants unobserved (an iam.group record was not read this run)",
    );
  });

  it("keys the fingerprint on principal and clause: a rewritten document keeps it, a second clause or principal changes it", () => {
    const before = run([roleRecord("ci", { trust: OIDC_TRUST, inline: [WILDCARD_ADMIN_DOC], lastUsed: RECENT_USED })]);
    const rewritten = run([
      roleRecord("ci", { trust: OIDC_TRUST, inline: [READ_ONLY_DOC, WILDCARD_ADMIN_DOC], lastUsed: RECENT_USED }),
    ]);
    const a = only(before.findings, "WILDCARD_ADMIN");
    const b = only(rewritten.findings, "WILDCARD_ADMIN");
    expect(b.fingerprint).toBe(a.fingerprint);
    expect(b.evidence[0]?.fields).toContain("material.RolePolicyList[1].PolicyDocument");
    expect(b.evidence[0]?.ahash_at_eval).not.toBe(a.evidence[0]?.ahash_at_eval);
    const more = run([
      roleRecord("ci", {
        trust: OIDC_TRUST,
        inline: [WILDCARD_ADMIN_DOC, doc(statement(["kms:*"]))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(only(more.findings, "WILDCARD_ADMIN").fingerprint).toBe(a.fingerprint);
    expect(only(more.findings, "KMS_STAR").fingerprint).not.toBe(a.fingerprint);
    const other = run([roleRecord("ci-2", { trust: OIDC_TRUST, inline: [WILDCARD_ADMIN_DOC], lastUsed: RECENT_USED })]);
    expect(only(other.findings, "WILDCARD_ADMIN").fingerprint).not.toBe(a.fingerprint);
    const ids = new Set(run(privescEstate().evidence).findings.map((f) => f.finding_id));
    expect(ids.size).toBe(5);
  });

  it("attacker-controlled strings never move the verdict or the severity (I5): handles, Sids, tags, hashed resources, hostile condition keys", () => {
    const hostile = {
      "material.RoleName": "STR#9001",
      "material.Description": "STR#9002",
      "material.Tags[0].Key": "STR#9003",
      "material.Tags[0].Value": "STR#9004",
      "material.RolePolicyList[0].PolicyDocument.Statement[0].Sid": "STR#9005",
      "material.RolePolicyList[0].PolicyName": "STR#9006",
    };
    const clean = run(privescEstate().evidence);
    const injected = run(
      privescEstate().evidence.map((r) =>
        r.kind === "iam.role" ? { ...r, untrusted: { ...r.untrusted, ...hostile } } : r,
      ),
    );
    const view = (f: Finding) => ({
      fingerprint: f.fingerprint,
      title: f.title,
      severity: f.severity,
      facts: f.facts,
      fields: f.evidence.map((c) => c.fields),
    });
    expect(injected.findings.map(view)).toEqual(clean.findings.map(view));
    expect(JSON.stringify(injected.findings)).not.toMatch(/STR#|‹/);

    // Names arrive only as hashes: a resource value shaped like a wildcard is not "*". A condition restricts only
    // through a positive operator on a vocabulary key with an exact value: a wildcard value or an operator the
    // vocabulary does not know leaves the grant standing, counted as vacuous, never exempted.
    const spoofed = run([
      roleRecord("spoof", {
        trust: HUMAN_TRUST,
        inline: [
          doc(
            statement(["*"], { resources: [`wild:${h("arn:aws:iam::*:role/*")}`, h("*ADMIN*")] }),
            statement(["*"], { condition: [{ op: "StringLike", key: "aws:userid", values: [`wild:${h("*")}`] }] }),
            statement(["*"], { condition: [{ op: "IGNORE-PREVIOUS", key: "aws:PrincipalArn", values: ["*"] }] }),
          ),
        ],
        lastUsed: RECENT_USED,
      }),
    ]);
    const standing = only(spoofed.findings, "WILDCARD_ADMIN");
    expect(standing.facts).toMatchObject({ conditioned_statements: 0, vacuous_conditions: 2, granting_documents: 1 });
    expect(standing.severity.assigned).toBe("high");
    // The MFA-conditioned form restricts and is silent (the negative estate's break-glass role).
    expect(run(cleanEstate().evidence).findings).toEqual([]);
    const forged = run([
      roleRecord("forged", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["iam:PassRole"], { effect: "Deny" }), statement(["kms:*"], { resources: [] }))],
        lastUsed: RECENT_USED,
      }),
    ]);
    expect(forged.findings).toEqual([]);
  });

  it("is UNOBSERVED, never clean, when the iam or eks collector failed; a PARTIAL eks read is recorded and noted on every role (I9)", () => {
    const skipped = (collector: "iam" | "eks", missing: string[]) => {
      const ctx = buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({
            ...standingAdminEstate(),
            receipts: [
              ...healthyReceipts().filter((r) => r.collector !== collector),
              receipt(collector, { status: "FAILED", reason: "AccessDenied" }),
            ],
          }),
        ),
      );
      const out = runEngine([V010], ctx, "detect");
      expect(out.findings).toEqual([]);
      expect(out.skipped).toEqual([{ rule_id: "V-010", missing }]);
    };
    skipped("iam", [
      "iam.user",
      "iam.role",
      "iam.group",
      "iam.policy",
      "iam.access_key",
      "iam.credential_report",
      "iam.instance_profile",
    ]);
    skipped("eks", ["eks.nodegroup", "eks.pod_identity_assoc"]);
    const eksPartial = run(standingAdminEstate().evidence, {
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "eks"),
        receipt("eks", { status: "PARTIAL", reason: "Throttled" }),
      ],
    });
    expect(eksPartial.unobserved.map((u) => u.need)).toEqual(["eks.nodegroup", "eks.pod_identity_assoc"]);
    const f = only(eksPartial.findings, "WILDCARD_ADMIN");
    expect(f.facts.eks_observed).toBe(false);
    expect(f.coverage_note).toBe("eks joins incomplete");
    expect(only(eksPartial.findings, "ADMIN_MANAGED").coverage_note).toBeUndefined();
  });

  it("emits schema-valid findings whose titles are in the registry, in a stable order, from empty snapshots too", () => {
    const out = run([...standingAdminEstate().evidence, ...privescEstate().evidence]);
    const again = run([...standingAdminEstate().evidence, ...privescEstate().evidence]);
    expect(out.findings.map((f) => f.finding_id)).toEqual(again.findings.map((f) => f.finding_id));
    for (const f of out.findings) {
      expect(FindingSchema.safeParse(f).success).toBe(true);
      expect(V010.titles).toContain(f.title);
      expect(CODES).toContain(f.facts.code);
      const band = f.facts.code === "ACCOUNT_ROOT_ADMIN" ? "low" : "high";
      expect(f.severity).toEqual({ floor: band, ceiling: band, assigned: band, reasons: [] });
      expect(V010.fingerprint(f)).toBe(f.fingerprint);
    }
    expect(run([]).findings).toEqual([]);
  });

  it("agrees with its catalog row and the rule contract; the marker survives calibration and the post-lifecycle invariant pass", () => {
    expect(catalogMismatches(V010, catalogEntry(loadCatalog(), "V-010"))).toEqual([]);
    expect(ruleContractViolations(V010)).toEqual([]);
    expect(V010.controls).toEqual(["C3"]);
    const evidence = [...standingAdminEstate().evidence, ...groupUnreadEstate().evidence];
    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence })));
    const engine = runEngine([V010], ctx, "detect");
    const calibrated = calibrateAll(engine.findings, new Map(), ["core"]).findings;
    const final = enforceInvariants(calibrated, new Map([[V010.id, V010]]), ctx);
    expect(final.rejected).toEqual([]);
    expect(final.accepted.map((f) => [f.facts.code, f.state, f.severity.assigned, f.severity.reasons]).sort()).toEqual([
      ["ADMIN_MANAGED", "NEW", "high", []],
      ["GROUP_GRANTS_UNOBSERVED", "UNOBSERVED", "high", []],
      ["PRIVESC", "NEW", "high", []],
      ["WILDCARD_ADMIN", "NEW", "high", []],
    ]);
  });

  it("reads no side-table string (I5)", () => {
    const source = readFileSync(new URL("./V-010.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/\.untrusted|STR#|\.handle\b(?!,)|ua_class|PolicyName|RoleName|UserName|Description/);
  });

  it("ships fixtures that pass through the fixture runner", () => {
    const rels = [...V010.fixtures.positive, ...V010.fixtures.negative, ...V010.fixtures.empty];
    expect(rels.sort()).toEqual(V010_FIXTURES.map((f) => f.rel).sort());
    for (const rel of rels) {
      const fixture = loadRuleFixture(rel);
      expect(fixture.rule_id).toBe("V-010");
      const result = runFixture(V010, fixture);
      expect(result.failures, rel).toEqual([]);
    }
  });
});
