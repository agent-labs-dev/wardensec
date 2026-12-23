import { describe, expect, it } from "vitest";
import { renderFinding } from "../../console/pages/finding.js";
import { CONTAIN_OPTIONS } from "../../defend/contain.js";
import { diffEvidence } from "../../diff/evidence.js";
import { computeLifecycle } from "../../diff/lifecycle.js";
import { buildCaseSeeds } from "../../intel/cases.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { type EventRecord, type EvidenceRecord, type Finding, sha256Hex, tidFor } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { dashboardFinding } from "../../run/digest.js";
import { ACCOUNT, baseInput, control, healthyReceipts, NOW, REGION, RUN_ID, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { projectEvidence } from "../evidence-view.js";
import { CODES, TITLES, V003 } from "./V-003.js";

const NAME = "trial-service";
const ID = "AROAEXAMPLE0000000011";
const REPLACEMENT = "AROAEXAMPLE0000000012";
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
const ARN = `arn:aws:iam::${ACCOUNT}:role/${NAME}`;
const at = (minutes: number) => new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
const window = { from: at(180), to: at(15) };
const trust = {
  Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
};

function fixture(o: { trust?: unknown } = {}) {
  const keyed = keyedHasher();
  const handles = new HandleTable({ rng: seededRng(20) });
  const ctx = { keyed, handles, ipClass: new IpClassifier([]), orgAccounts: new Set([ACCOUNT]) };
  const id = (n: number) => `0000${String(n).padStart(4, "0")}-1234-4abc-8def-0123456789ab`;
  function raw(n: number, eventName: string, time: number, requestParameters: object, over: object = {}) {
    return {
      eventVersion: "1.09",
      eventID: id(n),
      eventTime: at(time),
      eventName,
      eventSource: "iam.amazonaws.com",
      awsRegion: REGION,
      readOnly: false,
      sourceIPAddress: "198.51.100.7",
      recipientAccountId: ACCOUNT,
      userIdentity: {
        type: "IAMUser",
        arn: `arn:aws:iam::${ACCOUNT}:user/sample-operator`,
        principalId: "AIDAEXAMPLE0000000001",
        accountId: ACCOUNT,
        accessKeyId: "AKIAEXAMPLE0000000001",
      },
      requestParameters,
      responseElements: null,
      ...over,
    };
  }
  function event(v: unknown) {
    const out = normaliseCloudTrailRecord(v, ctx);
    if (!out.ok) throw new Error(out.detail);
    return out.record;
  }
  const create = event(
    raw(
      1,
      "CreateRole",
      100,
      { roleName: NAME, assumeRolePolicyDocument: JSON.stringify(o.trust ?? trust) },
      {
        responseElements: { role: { roleId: ID, arn: ARN } },
      },
    ),
  );
  const remove = event(raw(2, "DeleteRole", 30, { roleName: NAME }));
  const attachment = (n: number, minutes: number) =>
    event(raw(n, "AttachRolePolicy", minutes, { roleName: NAME, policyArn: ADMIN }));
  const attach = attachment(3, 80);
  const detach = event(raw(4, "DetachRolePolicy", 38, { roleName: NAME, policyArn: ADMIN }));
  const use = (issuer = ID, minutes = 60) =>
    event(
      raw(
        5,
        "ListRoles",
        minutes,
        {},
        {
          readOnly: true,
          userIdentity: {
            type: "AssumedRole",
            arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${NAME}/fixture-session`,
            principalId: `${issuer}:fixture-session`,
            accountId: ACCOUNT,
            accessKeyId: "ASIAEXAMPLE0000000011",
            sessionContext: { sessionIssuer: { type: "Role", principalId: issuer, arn: ARN, userName: NAME } },
          },
        },
      ),
    );
  function role(over: object = {}) {
    const out = normaliseEvidence(
      "iam.role",
      {
        RoleName: NAME,
        RoleId: ID,
        Arn: ARN,
        CreateDate: at(100),
        AssumeRolePolicyDocument: trust,
        AttachedManagedPolicies: [],
        RolePolicyList: [],
        RoleLastUsed: {},
        ...over,
      },
      {
        keyed,
        handles,
        run_id: RUN_ID,
        account: ACCOUNT,
        region: "global",
        observed_at: NOW,
        source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("role inventory") },
      },
    );
    if (!out.ok) throw new Error(out.detail);
    return out.record;
  }
  const updateTrust = event(raw(6, "UpdateAssumeRolePolicy", 76, { roleName: NAME, policyDocument: "{}" }));
  const inline = event(
    raw(7, "PutRolePolicy", 85, {
      roleName: NAME,
      policyName: "ops",
      policyDocument: JSON.stringify({ Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
    }),
  );
  const profile = event(raw(8, "AddRoleToInstanceProfile", 65, { roleName: NAME, instanceProfileName: "worker" }));
  return { create, remove, attach, attachment, detach, use, role, handles, updateTrust, inline, profile };
}

function roleFindings(
  events: EventRecord[],
  evidence: EvidenceRecord[] = [],
  partial = false,
  trustUnread = false,
): Finding[] {
  const receipts = [
    ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events" && r.collector !== "iam"),
    receipt("cloudtrail-events", {
      controls: [control("C2", "PASS", { account: ACCOUNT, region: REGION })],
      ...(partial ? { status: "PARTIAL" as const } : {}),
    }),
    receipt("iam", { controls: [control("C3", "PASS", { account: ACCOUNT, region: "global" })] }),
  ];
  const input = RuleCtxInput.parse(
    baseInput({
      evidence,
      events,
      receipts,
      run: {
        run_id: RUN_ID,
        hub_account: ACCOUNT,
        event_window: window,
      },
    }),
  );
  const ctx = buildRuleCtx(input);
  const needStatus = ctx.coverage.needStatus;
  const out = runEngine(
    [V003],
    trustUnread
      ? {
          ...ctx,
          coverage: {
            ...ctx.coverage,
            needStatus: (need, scope) =>
              need === "ev:trust/UpdateAssumeRolePolicy" ? "ABSENT" : needStatus(need, scope),
          },
        }
      : ctx,
    "detect",
  );
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

function evaluate(...args: Parameters<typeof roleFindings>): Finding {
  const finding = roleFindings(...args).find((f) => f.facts.code === CODES.new_role);
  if (finding === undefined) throw new Error("Expected the existing role check");
  return finding;
}

function report(finding: Finding, handles: HandleTable) {
  const row = dashboardFinding(finding, {
    handles,
    verdicts: null,
    suppressions: [],
    accounts: [{ id: ACCOUNT }],
    coverage: {
      accounts: [ACCOUNT],
      regions_by_account: { [ACCOUNT]: [REGION] },
      clusters: [],
      receipts: [],
      controls: { pass: 0, fail: 0, na: 0 },
      org_mode: "none",
      planned_collectors: [],
      cluster_reads: {},
    },
  });
  return renderFinding({
    board: { ...dashboardInput(), findings: [row] },
    finding: row,
    evidence: projectEvidence(finding, { records: [] }),
    now: new Date(NOW),
    role: "viewer",
    intent: null,
    runs: [],
  }).body;
}

function seeds(finding: Finding, events: EventRecord[], evidence: EvidenceRecord[] = []) {
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: NOW,
    horizon: NOW,
    events,
    evidence,
    findings: [finding],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: [REGION] }, clusters: [] },
  });
  return buildCaseSeeds(store, []).cases;
}

describe("V-003 deployer-created privileged roles", () => {
  it("reports a proven escalation grant and leaves routine or unread deployment writes quiet", () => {
    const { create, role, inline } = fixture();
    const deploy = { ...create, principal: { ...create.principal, is_deployer: true } };
    const granted = role({
      RolePolicyList: [
        {
          PolicyName: "ops",
          PolicyDocument: {
            Statement: [{ Effect: "Allow", Action: "iam:PutRolePolicy", Resource: "*" }],
          },
        },
      ],
    });
    expect(evaluate([deploy, inline], [granted])).toMatchObject({
      severity: { assigned: "high" },
      facts: { role_current_grant: "privesc", deployer_privileged: true },
    });
    expect(roleFindings([deploy], [role()])).toEqual([]);
    expect(roleFindings([deploy, inline])).toEqual([]);
  });

  it("joins an instance profile assignment to the privileged role generation", () => {
    const { create, attach, profile, role } = fixture();
    const f = evaluate([create, attach, profile], [role()]);
    expect(f.facts.role_added_to_instance_profile).toBe(true);
    expect(f.evidence.map((e) => e.ref)).toContain(profile.tid);
    expect(
      evaluate([create, attach, { ...profile, account: "111122223333" }], [role()]).facts
        .role_added_to_instance_profile,
    ).toBeUndefined();
  });

  it("surfaces a deployer-created role handed AdministratorAccess at high", () => {
    const { create, attach, role } = fixture();
    const deployerCreate: EventRecord = { ...create, principal: { ...create.principal, is_deployer: true } };
    const f = evaluate([deployerCreate, attach], [role()]);
    expect(f).toMatchObject({
      title: TITLES.new_role,
      severity: { floor: "high" },
      facts: { code: CODES.new_role, by_deployer: true, deployer_privileged: true },
    });
  });
});

describe("V-003 evidence for a service role's creation, use and deletion", () => {
  it("shows an explicitly empty service role, then creator cleanup with stable links and no case or action", () => {
    const { create, remove, role, handles } = fixture();
    const inventory = role();
    const present = evaluate([create], [inventory]);
    expect(present).toMatchObject({
      title: TITLES.service_role_context,
      severity: { assigned: "info" },
      facts: { role_current: "present", role_current_identity_policies_empty: true, role_use: "iam_no_last_use" },
    });
    expect(report(present, handles)).toContain("IAM returned no last-use timestamp.");
    const cleaned = evaluate([create, remove]);
    expect(cleaned.finding_id).toBe(present.finding_id);
    expect(cleaned).toMatchObject({
      title: TITLES.service_role_cleanup,
      severity: { assigned: "info" },
      facts: {
        role_current: "absent",
        role_use: "unobserved",
        role_grant: "unobserved",
        role_deleted_by_creator_credential: true,
      },
    });
    expect(cleaned.evidence.map((e) => e.ref)).toEqual([create.tid, remove.tid]);
    const body = report(cleaned, handles);
    expect(body).toContain("DeleteRole succeeded using the creating credentials");
    expect(body).toContain("The original role ID is absent");
    expect(body).toContain("Use of this role remains unobserved.");
    expect(seeds(cleaned, [create, remove])).toEqual([]);
    for (const finding of [present, cleaned]) {
      expect(CONTAIN_OPTIONS[`${finding.rule_id}::${finding.title}`]).toBeUndefined();
      expect(V003.fingerprint?.(finding)).toBe(finding.fingerprint);
    }
  });

  it("keeps the Critical grant and exact-role use after deletion with the same case seed", () => {
    const { create, attach, use, detach, remove, handles } = fixture();
    const call = use();
    const calls = [create, attach, call];
    const before = evaluate(calls);
    const after = evaluate([...calls, detach, remove]);
    expect(before.title).toBe(TITLES.new_role);
    expect(CONTAIN_OPTIONS[`V-003::${before.title}`]).toBeDefined();
    expect(after.finding_id).toBe(before.finding_id);
    expect(after).toMatchObject({
      title: TITLES.privileged_role_deleted,
      severity: { assigned: "critical" },
      facts: {
        role_current: "absent",
        role_grant: "administrator_policy_attached",
        role_use: "observed",
        role_use_after_admin_attach: true,
        last_call_at: call.time,
      },
    });
    expect(after.evidence[0]?.ref).toBe(create.tid);
    expect(after.evidence.map((e) => e.ref)).toEqual(expect.arrayContaining([attach.tid, call.tid, remove.tid]));
    const body = report(after, handles);
    expect(body).toContain("A successful call from this role was observed after the attachment.");
    expect(body).toContain("The original role ID is absent");
    expect(CONTAIN_OPTIONS[`V-003::${after.title}`]).toBeUndefined();
    const earlierSeeds = seeds(before, calls);
    expect(earlierSeeds).toHaveLength(1);
    expect(seeds(after, [...calls, detach, remove]).map((x) => x.case_id)).toEqual(earlierSeeds.map((x) => x.case_id));
  });

  it("keeps an inline grant, its use and the deletion Critical with a case", () => {
    const { create, inline, use, remove } = fixture();
    const calls = [create, inline, use(), remove];
    const found = evaluate(calls);
    expect(found).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: { role_policy_changes_observed: true, role_use: "observed", role_current: "absent" },
    });
    expect(found.attack.attck).toEqual(["T1136.003", "T1098"]);
    expect(seeds(found, calls)).toHaveLength(1);
  });

  it("cites the second attachment when use was observed only after reattachment", () => {
    const { create, attach, attachment, detach, use, remove } = fixture();
    const second = attachment(6, 36);
    const finding = evaluate([create, attach, detach, second, use(ID, 33), remove]);
    expect(finding.facts.role_use_after_admin_attach).toBe(true);
    expect(finding.evidence.map((e) => e.ref)).toContain(second.tid);
    const between = evaluate([create, attach, detach, second, use(ID, 37), remove]);
    expect(between.facts.role_use_after_admin_attach).toBe(false);
  });

  it("keeps name-based writes unverified on a partial read and rejects use by a replacement role ID", () => {
    const { create, attach, use, remove, role, handles } = fixture();
    const f = evaluate([create, attach, remove, use(REPLACEMENT)], [role({ RoleId: REPLACEMENT })], true);
    // An unread interval cannot vouch for an empty role: the creation keeps its Critical floor.
    expect(f).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: {
        record_joined: false,
        role_current: "absent",
        role_use: "unobserved",
        role_grant: "related_attachment_unverified",
      },
    });
    expect(f.evidence.map((e) => e.ref)).toEqual([create.tid]);
    expect(report(f, handles)).toContain("incomplete history could not bind it to the original role ID");
  });

  it("does not attribute a different credential's deletion to the creating session", () => {
    const { create, remove } = fixture();
    const f = evaluate([create, { ...remove, principal: { ...remove.principal, access_key_h: "f".repeat(32) } }]);
    expect(f.title).toBe(TITLES.service_role_context);
    expect(f.facts).toMatchObject({ role_current: "absent", role_deleted_by_creator_credential: false });
  });

  it("records trust changes and withholds the cleanup classification on an unread trust interval", () => {
    const { create, remove, role, updateTrust, handles } = fixture();
    const incomplete = evaluate([create, remove], [], false, true);
    expect(incomplete).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: {
        role_iam_change_history: "incomplete",
        role_current: "absent",
        role_deleted_by_creator_credential: true,
      },
    });
    const changed = evaluate([create, updateTrust, remove]);
    expect(changed).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: { role_trust_change_observed: true, role_service_trust_at_creation: true, role_current: "absent" },
    });
    expect(changed.evidence.map((e) => e.ref)).toContain(updateTrust.tid);
    expect(report(changed, handles)).toContain("A trust policy update was observed for this role.");

    const currentDifferent = evaluate(
      [create],
      [
        role({
          AssumeRolePolicyDocument: {
            Statement: [
              { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` }, Action: "sts:AssumeRole" },
            ],
          },
        }),
      ],
    );
    expect(currentDifferent).toMatchObject({
      title: TITLES.new_role,
      facts: { role_service_trust_at_creation: true, role_current_trust: "other" },
    });
  });

  it("uses the issuer account and strictly later successful calls, independently of the recipient account", () => {
    const { create, remove, attach, use } = fixture();
    const other = "111122223333";
    const call = use();
    const before = use(ID, 110);
    const sameSecond = use(ID, 100);
    const failed = { ...call, error_code: "AccessDenied" };
    const differentIssuer = { ...call, principal: { ...call.principal, account: other } };
    for (const unrelated of [before, sameSecond, failed, differentIssuer])
      expect(evaluate([create, remove, unrelated])).toMatchObject({
        title: TITLES.service_role_cleanup,
        facts: { role_use: "unobserved", role_use_after_admin_attach: false },
      });
    const acrossAccount = { ...call, account: other };
    // Observed use of the new role is not an empty role's cleanup: Critical, as before.
    expect(evaluate([create, remove, acrossAccount])).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: { role_use: "observed" },
    });
    expect(evaluate([create, attach, acrossAccount])).toMatchObject({
      title: TITLES.new_role,
      facts: { role_use_after_admin_attach: true },
    });
  });

  it("ends the grant interval at recreation even when the former issuer is still visible", () => {
    const { create, attach, use } = fixture();
    const replacement = {
      ...create,
      tid: use().tid,
      time: at(70),
      request: { ...create.request, "role.roleId_h": "d".repeat(32) },
    };
    const late = { ...use(ID, 60), tid: tidFor("00000015-1234-4abc-8def-0123456789ab") };
    const result = evaluate([create, attach, replacement, late]);
    expect(result.facts).toMatchObject({
      role_use: "observed",
      role_grant: "administrator_policy_attached",
      role_use_after_admin_attach: false,
    });
  });

  it("uses the prior contextual board format without inheriting its snapshot or transferring evidence to another ID", () => {
    const { create, attach, use, role } = fixture();
    const called = use();
    const prior = evaluate([create, attach, called], [role()]);
    const { role_current_trust, role_current_grant, role_iam_change_history, ...oldFacts } = prior.facts;
    const baseline = [{ ...prior, state: "PERSISTING" as const, facts: oldFacts }];
    const diff = diffEvidence({ current: [], baseline: [], receipts: [] });
    const current = evaluate([create], [], true);
    const run = (row: Finding) =>
      computeLifecycle({
        now: NOW,
        diff,
        receipts: [],
        current: [row],
        baseline,
      }).findings[0];
    const held = run(current);
    expect(held).toMatchObject({
      state: "PERSISTING",
      severity: { assigned: "critical" },
      facts: { role_current: "absent", role_use_after_admin_attach: true, role_grant: "administrator_policy_attached" },
    });
    expect(held?.facts.role_current_identity_policies_empty).toBeUndefined();
    expect(held?.evidence.map((e) => e.ref)).toEqual([
      create.tid,
      ...prior.evidence
        .slice(1)
        .filter((e) => e.ref.startsWith("t/"))
        .map((e) => e.ref),
    ]);
    const differentId = { ...current, facts: { ...current.facts, target_h: "f".repeat(32) } };
    expect(run(differentId)?.facts.role_use_after_admin_attach).toBe(false);
  });

  it("retains a current administrator grant from exact IAM evidence without assuming use", () => {
    const { create, role } = fixture();
    const f = evaluate(
      [create],
      [role({ AttachedManagedPolicies: [{ PolicyName: "AdministratorAccess", PolicyArn: ADMIN }] })],
    );
    expect(f).toMatchObject({
      title: TITLES.new_role,
      severity: { assigned: "critical" },
      facts: { role_current: "present", role_use: "iam_no_last_use", role_grant: "admin" },
    });
    expect(CONTAIN_OPTIONS[`V-003::${f.title}`]).toBeDefined();
  });
});
