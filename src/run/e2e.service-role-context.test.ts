import { expect, it } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import { caseBody } from "../console/pages/case.js";
import { renderFinding } from "../console/pages/finding.js";
import { liveSections } from "../console/pages/now.js";
import { parseCaseForDefend } from "../defend/case-input.js";
import { CONTAIN_OPTIONS } from "../defend/contain.js";
import { RunId, stateKeys, tidFor } from "../model/index.js";
import { RunContain } from "../model/run-contain.js";
import { TITLES } from "../rules/core/V-003.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";
import { casesOf } from "./steps/cases.js";

function roleEstate() {
  const estate = makeOfflineEstate({ signed: true });
  const trust = {
    Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
  };
  const adminPolicy = "arn:aws:iam::aws:policy/AdministratorAccess";
  const eid = (n: number) => `deb101ca-720a-4ca0-8ce3-${n.toString().padStart(12, "0")}`;
  const raw = (n: number, name: string, ago: number, requestParameters: object, extra: object = {}) =>
    ({
      eventVersion: "1.09",
      eventID: eid(n),
      eventTime: new Date(estate.clock.now() - ago * 60_000).toISOString(),
      eventName: name,
      eventSource: "iam.amazonaws.com",
      awsRegion: HOME_REGION,
      readOnly: false,
      userAgent: "aws-cli/2.17.0",
      sourceIPAddress: "198.51.100.50",
      recipientAccountId: HUB,
      userIdentity: {
        type: "IAMUser",
        accountId: HUB,
        arn: `arn:aws:iam::${HUB}:user/sample-operator`,
        principalId: "AIDAEXAMPLE0000000056",
        accessKeyId: "AKIAEXAMPLE0000000056",
      },
      requestParameters,
      responseElements: null,
      ...extra,
    }) as TrailEvent;
  return { estate, raw, eid, trust, adminPolicy };
}

it("writes distinct service cleanup and used administrator-grant evidence through a full Watch scan", async () => {
  const { estate, raw, eid, trust, adminPolicy } = roleEstate();
  const empty = "sample-cleanup-role";
  const privileged = "sample-granted-role";
  const emptyId = "AROAEXAMPLE0000000056";
  const privilegedId = "AROAEXAMPLE0000000057";
  const roleArn = `arn:aws:iam::${HUB}:role/${privileged}`;
  estate.scenario.history = [
    raw(
      1,
      "CreateRole",
      110,
      { roleName: empty, assumeRolePolicyDocument: JSON.stringify(trust) },
      {
        responseElements: { role: { arn: `arn:aws:iam::${HUB}:role/${empty}`, roleId: emptyId } },
      },
    ),
    raw(2, "DeleteRole", 88, { roleName: empty }),
    raw(
      3,
      "CreateRole",
      80,
      { roleName: privileged, assumeRolePolicyDocument: JSON.stringify(trust) },
      {
        responseElements: { role: { arn: roleArn, roleId: privilegedId } },
      },
    ),
    raw(4, "AttachRolePolicy", 75, { roleName: privileged, policyArn: adminPolicy }),
    raw(
      5,
      "ListRoles",
      70,
      {},
      {
        readOnly: true,
        userIdentity: {
          type: "AssumedRole",
          accountId: HUB,
          arn: `arn:aws:sts::${HUB}:assumed-role/${privileged}/sample-activity`,
          principalId: `${privilegedId}:sample-activity`,
          accessKeyId: "ASIAEXAMPLE0000000057",
          sessionContext: {
            sessionIssuer: {
              type: "Role",
              accountId: HUB,
              arn: roleArn,
              principalId: privilegedId,
              userName: privileged,
            },
          },
        },
      },
    ),
    raw(6, "DetachRolePolicy", 64, { roleName: privileged, policyArn: adminPolicy }),
    raw(7, "DeleteRole", 55, { roleName: privileged }),
  ];
  const run = await liveRun(estate, 1);
  const c = compositionOf(run.artifacts);
  const findings = run.artifacts.findings;
  const cleanup = findings.find((f) => f.rule_id === "V-003" && f.evidence[0]?.ref === tidFor(eid(1)));
  const risk = findings.find((f) => f.rule_id === "V-003" && f.evidence[0]?.ref === tidFor(eid(3)));
  expect(cleanup).toMatchObject({
    title: TITLES.service_role_cleanup,
    severity: { assigned: "info" },
    facts: { role_current: "absent", role_use: "unobserved" },
  });
  expect(risk).toMatchObject({
    title: TITLES.privileged_role_deleted,
    severity: { assigned: "critical" },
    facts: { role_current: "absent", role_use_after_admin_attach: true },
  });
  if (cleanup === undefined || risk === undefined || c.dashboard === null)
    throw new Error("Expected a complete scan board");
  const board = c.dashboard.input;
  const row = board.findings.find((f) => f.fid === cleanup.finding_id);
  if (row === undefined) throw new Error("Expected the persisted cleanup projection");
  const page = renderFinding({
    finding: row,
    evidence: projectEvidence(cleanup, { records: [] }),
    board,
    role: "viewer",
    intent: null,
    now: new Date(estate.clock.now()),
    runs: [],
  }).body;
  expect(page).toContain("DeleteRole succeeded using the creating credentials");
  expect(page).toContain("Use of this role remains unobserved");
  expect(CONTAIN_OPTIONS[`V-003::${row.title}`]).toBeUndefined();
  expect(casesOf(c)?.cases.flatMap((record) => record.case.findings)).toContain(risk.finding_id);
  expect(casesOf(c)?.cases.flatMap((record) => record.case.findings)).not.toContain(cleanup.finding_id);
}, 120_000);

it("promotes a persisted informational role after the lookup lag and holds its finding and case through partial reads", async () => {
  const { estate, raw, eid, trust, adminPolicy } = roleEstate();
  const name = "sample-late-role";
  const arn = `arn:aws:iam::${HUB}:role/${name}`;
  const original = "AROAEXAMPLE0000000058";
  const replacement = "AROAEXAMPLE0000000059";
  const anchor = tidFor(eid(11));
  const grant = tidFor(eid(12));
  const used = tidFor(eid(13));
  const minute = 60_000;
  await liveRun(estate, 1);
  estate.clock.advance(60 * minute);

  const create = (n: number, id: string, ago: number) =>
    raw(
      n,
      "CreateRole",
      ago,
      { roleName: name, assumeRolePolicyDocument: JSON.stringify(trust) },
      { responseElements: { role: { arn, roleId: id } } },
    );
  const made = create(11, original, 36);
  const attached = raw(12, "AttachRolePolicy", 12, { roleName: name, policyArn: adminPolicy });
  const use = raw(
    13,
    "ListRoles",
    7,
    {},
    {
      readOnly: true,
      userIdentity: {
        type: "AssumedRole",
        accountId: HUB,
        arn: `arn:aws:sts::${HUB}:assumed-role/${name}/fixture-use`,
        principalId: `${original}:fixture-use`,
        accessKeyId: "ASIAEXAMPLE0000000058",
        sessionContext: { sessionIssuer: { type: "Role", accountId: HUB, arn, principalId: original } },
      },
    },
  );
  const inventory = (made: TrailEvent, id: string, attached: boolean) => [
    {
      RoleName: name,
      Arn: arn,
      RoleId: id,
      Path: "/",
      CreateDate: new Date(made.eventTime),
      AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify(trust)),
      AttachedManagedPolicies: attached ? [{ PolicyName: "AdministratorAccess", PolicyArn: adminPolicy }] : [],
      RolePolicyList: [],
      RoleLastUsed: {},
    },
  ];
  async function scan(index: number, creation = anchor) {
    const run = await liveRun(estate, index, { again: true });
    const c = compositionOf(run.artifacts);
    const runId = RunId.parse(run.run_id);
    const persisted = await c.store?.getFindings(runId);
    const row = persisted?.findings.find((f) => f.rule_id === "V-003" && f.evidence[0]?.ref === creation);
    const board = await c.store?.getDashboardRunInput(runId);
    const displayed = board?.findings.find((f) => f.fid === row?.finding_id);
    const live = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!row || !board || !displayed || !live.ok) throw new Error(`Missing role projection in scan ${index}`);
    const container = estate.bucket.getJson(stateKeys.runContain(LIVE_INSTANCE, runId));
    const contain = container == null ? undefined : RunContain.parse(container);
    const finding = renderFinding({
      finding: displayed,
      evidence: projectEvidence(row, { records: [] }),
      board,
      role: "viewer",
      intent: null,
      now: new Date(estate.clock.now()),
      runs: [],
    }).body;
    const kase = live.value.cases.find((item) => item.findings.includes(row.finding_id));
    const caseHash = casesOf(c)?.cases.find((item) => item.case.case_id === kase?.case_id)?.case_sha256;
    const proposalBytes =
      c.store === null ? undefined : estate.bucket.objects.get(`${c.store.prefix}/proposals/cases/${caseHash}.json`);
    const proposal =
      proposalBytes === undefined ? null : parseCaseForDefend(Buffer.from(proposalBytes).toString("utf8"));
    return {
      row,
      displayed,
      board,
      finding,
      kase,
      proposal: proposal?.ok === true ? proposal.value : null,
      snapshot: live.value,
      contain: contain?.findings.find((f) => f.finding_id === row.finding_id),
    };
  }

  const detached = raw(14, "DetachRolePolicy", 6, { roleName: name, policyArn: adminPolicy });
  estate.scenario.history = [made, attached, use, detached];
  estate.scenario.iamRoles = inventory(made, original, false);
  const info = await scan(2);
  expect(info.row).toMatchObject({ title: TITLES.service_role_context, severity: { assigned: "info" } });
  expect(info.kase).toBeUndefined();
  expect(info.contain).toBeUndefined();

  estate.clock.advance(30 * minute);
  // IAM reads empty both times. All three calls become visible as the event lookup lag moves forward.
  const confirmed = await scan(3);
  expect(confirmed.row.finding_id).toBe(info.row.finding_id);
  expect(confirmed.row).toMatchObject({
    state: "CHANGED",
    severity: { assigned: "critical" },
    facts: {
      role_current: "present",
      role_current_identity_policies_empty: true,
      role_grant: "administrator_policy_attached",
      role_use_after_admin_attach: true,
    },
  });
  expect(confirmed.row.evidence.map((e) => e.ref)).toEqual(expect.arrayContaining([grant, used]));
  expect(confirmed.contain?.targets).toEqual([expect.objectContaining({ arn, unique_id: original })]);
  if (confirmed.kase === undefined) throw new Error("The late evidence did not open a case");
  const caseId = confirmed.kase.case_id;
  expect(confirmed.proposal?.actors.map((a) => a.exact)).toContainEqual({
    kind: "sts.session",
    issuer: expect.objectContaining({ arn, unique_id: original }),
  });

  estate.clock.advance(60 * minute);
  estate.scenario.lookupDeniedNames = ["AttachRolePolicy", "ListRoles", "UpdateAssumeRolePolicy"];
  estate.scenario.writesThrottledBefore = new Date(estate.clock.now() - 30 * minute).toISOString();
  const partial = await scan(4);
  expect(partial.row).toMatchObject({
    finding_id: info.row.finding_id,
    severity: { assigned: "critical" },
    facts: {
      role_current: "present",
      role_current_identity_policies_empty: true,
      role_iam_change_history: "incomplete",
      role_grant: "administrator_policy_attached",
      role_use_after_admin_attach: true,
    },
  });
  expect(partial.displayed.evidence).toEqual(expect.arrayContaining([grant, used]));
  expect(partial.kase).toMatchObject({ case_id: caseId, severity: { word: "critical" } });

  estate.clock.advance(60 * minute);
  estate.scenario.iamDenied = true;
  estate.scenario.lookupDeniedNames = ["CreateRole", "AttachRolePolicy", "ListRoles"];
  const unread = await scan(5);
  expect(unread.row).toMatchObject({
    finding_id: info.row.finding_id,
    state: "UNOBSERVED",
    severity: { assigned: "critical" },
    facts: { role_current: "unknown", role_grant: "administrator_policy_attached", role_use_after_admin_attach: true },
  });
  expect(unread.row.facts.role_current_identity_policies_empty).toBeUndefined();
  expect(unread.contain).toBeUndefined();
  expect(unread.proposal?.actors.map((a) => a.exact) ?? []).not.toContainEqual(
    expect.objectContaining({ issuer: expect.objectContaining({ arn }) }),
  );
  expect(unread.finding).toContain("Current presence could not be verified.");
  expect(unread.finding).toContain("A successful call from this role was observed after the attachment.");
  expect(unread.kase).toMatchObject({ case_id: caseId, severity: { word: "critical" } });
  if (unread.kase === undefined) throw new Error("The partial scan did not keep the live case");
  expect(caseBody(unread.snapshot, unread.kase)).toContain(`href="/${info.row.finding_id}"`);
  expect(
    liveSections({
      page: "now",
      snapshot: unread.snapshot,
      now: new Date(estate.clock.now()),
      board: unread.board,
      boardNotice: "",
    }),
  ).toContain(`/c/${caseId}`);

  estate.clock.advance(60 * minute);
  estate.scenario.iamDenied = false;
  delete estate.scenario.lookupDeniedNames;
  delete estate.scenario.writesThrottledBefore;
  const remade = create(16, replacement, 28);
  estate.scenario.history.push(raw(15, "DeleteRole", 34, { roleName: name }), remade);
  estate.scenario.iamRoles = inventory(remade, replacement, false);
  const retired = await scan(6);
  expect(retired.row).toMatchObject({
    finding_id: info.row.finding_id,
    title: TITLES.privileged_role_deleted,
    severity: { assigned: "critical" },
    facts: { role_current: "absent", role_use_after_admin_attach: true },
  });
  expect(retired.contain).toBeUndefined();
  expect(retired.proposal?.actors.map((a) => a.exact) ?? []).not.toContainEqual(
    expect.objectContaining({ issuer: expect.objectContaining({ arn }) }),
  );
  const recreated = retired.board.findings.find((f) => f.rule_id === "V-003" && f.evidence.includes(tidFor(eid(16))));
  expect(recreated).toMatchObject({ title: TITLES.service_role_context, severity: "info" });
  expect(recreated?.evidence).not.toContain(used);
  expect(recreated?.fid).not.toBe(info.row.finding_id);
}, 120_000);
