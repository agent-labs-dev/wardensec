import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { EvidenceRecord, Finding } from "../../model/index.js";
import { Finding as FindingSchema } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { ACCOUNT, baseInput, healthyReceipts, OTHER_ACCOUNT, receipt } from "../__fixtures__/estate.js";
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
import { CODES, STALE_DAYS, TITLES, V010 } from "./V-010.js";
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
    const parsed = normalisePolicyDocument(JSON.stringify({ Statement }), "Policy", h);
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
    expect(assess(...exclusions, "iam:DeleteRolePolicy")).toEqual([]);
    expect(assess(...exclusions, "iam:*")).toEqual([]);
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
    expect(assess(bounded, cap([...blocked, `iam:Delete${name}PermissionsBoundary`]))).toEqual(quiet);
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
      expect(only(rows({ Bool: { "aws:MultiFactorAuthPresent": false } }), "PRIVESC").severity.assigned).toBe("medium");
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
    const capped = run([
      roleRecord("bounded", {
        trust: EC2_TRUST,
        inline: [WILDCARD_ADMIN_DOC],
        boundary: READ_ONLY_ARN,
        lastUsed: RECENT_USED,
      }),
      readOnly,
    ]);
    expect(capped.findings).toEqual([]);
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
      managedPolicyRecord(READ_ONLY_ARN, READ_ONLY_DOC),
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
