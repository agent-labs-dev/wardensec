import { readFileSync } from "node:fs";
import { join } from "node:path";
import { CloudWatchLogsClient, FilterLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { DescribeInstancesCommand, DescribeNetworkInterfacesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { DescribeAccessEntryCommand, EKSClient, ListAccessEntriesCommand } from "@aws-sdk/client-eks";
import { GetAccountAuthorizationDetailsCommand, IAMClient, SimulatePrincipalPolicyCommand } from "@aws-sdk/client-iam";
import { ListParentsCommand, ListPoliciesForTargetCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { GetObjectCommand, ListObjectVersionsCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { DefendConfig } from "../../authority/kernel/kinds/defend.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { readOnlyDefendS3 } from "../../cli/defend-store.js";
import { workloads } from "../../collectors/k8s/__fixtures__/cluster.js";
import type { K8sTransport } from "../../collectors/k8s/client.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { timeline, text as timelineText } from "../../console/__fixtures__/contain.js";
import { SILENT_TICK_AGE_S } from "../../defend/integrity.js";
import { targetArns } from "../../defend/who-can-change.js";
import { createObsLogger } from "../../log.js";
import type { AccountId, ClusterName } from "../../model/index.js";
import { DefendAnchor, RunLedgerRecord } from "../../model/ledger.js";
import { stateKeys } from "../../model/manifest.js";
import { isSelfCode, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { A17PathRecord, a17PathRecord } from "../../selfcheck/defend-reads.js";
import { fixtureDeploymentPath } from "../../testing/defend-targets.js";
import { type DefendEntry, type EntryDraft, sealEntry } from "../../verifier/ledger.js";
import { ledgerKey } from "../../verifier/store.js";
import type { TrailEvent } from "../../verifier/trail-confirm.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB as ESTATE_HUB,
  HOME_REGION as ESTATE_REGION,
  installAwsMocks,
  makeOfflineEstate,
} from "../__fixtures__/estate.js";
import {
  DEFEND_AUDIT_CODES,
  DEFEND_ESTATE_CODES,
  type DefendCheckInput,
  defendUnobserved,
  pipelineSamples,
  runDefendChecks,
} from "../defend-checks.js";
import { runLifecycle } from "../lifecycle.js";
import type { S3PathClients } from "../s3-path-check.js";
import { buildStages } from "../stages.js";

// (scanner side): the run's Defend proof over a fixture estate, through the production reads adapter
// (src/selfcheck/defend-reads.ts) on real SDK clients that aws-sdk-client-mock answers, DefendConfig, the real undo
// ledger (sealed entries, read through the CLI's read-only S3 store and loadLedger) and the echo group's healthy ticks.

const HUB = "111111111111" as AccountId;
const SPOKE = "444455556666" as AccountId;
const MGMT = "999999999999" as AccountId;
const HOME = "eu-west-1";
const CLUSTER = "prod" as ClusterName;
const NOW = Date.parse("2026-10-19T14:00:00Z");
const VERIFIER = `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const ADMIN = `arn:aws:iam::${HUB}:role/admin`;
const INTRUDER = `arn:aws:iam::${HUB}:user/intruder`;
const BUCKET = "wd-state";
const INSTANCE = "prod";

const trustDoc = (...principals: string[]) =>
  encodeURIComponent(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { AWS: principals }, Action: "sts:AssumeRole" }],
    }),
  );

function role(account: string, name: string, id: string, extra: Record<string, unknown> = {}) {
  return {
    RoleName: name,
    RoleId: id,
    Arn: `arn:aws:iam::${account}:role/${name}`,
    Path: "/",
    AttachedManagedPolicies: [],
    Tags: [],
    ...extra,
  };
}

interface Estate {
  readonly defendOn: boolean;
  readonly tickAgoMs: number | null;
  readonly ledger: readonly DefendEntry[];
  readonly record: A17PathRecord | null;
  readonly trail?: DefendCheckInput["trail"];
}

// ---- the ledger, sealed as the verifier seals it --------------------------------------------------------------

type Obj = { [k: string]: Json };
const vector = JSON.parse(
  readFileSync(join(import.meta.dirname, "../../verifier/__vectors__/records/00.json"), "utf8"),
) as { text: string; expect: { hash: string } };
const REQUEST = JSON.parse(vector.text) as Obj;
const ACT = vector.expect.hash;
const ANCHOR = { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 };
const KEY_APPLIED = "ASIAEXAMPLEEXAMPLE02";
const SESSION = {
  role_arn: `arn:aws:iam::${SPOKE}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: KEY_APPLIED,
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};

function sealed(drafts: readonly EntryDraft[]): DefendEntry[] {
  const out: DefendEntry[] = [];
  for (const d of drafts)
    out.push(
      sealEntry(d, out.at(-1) ?? null, {
        verifier_build: "b".repeat(64),
        at: "2026-10-19T12:00:00Z",
        authority_anchor: ANCHOR,
      }),
    );
  return out;
}

/** An act accepted at 12:00 that expired at 13:00 and was never put back, and its call that AWS answered ok. */
const OVERDUE_LEDGER = sealed([
  {
    kind: "accepted",
    act_hash: ACT,
    request: REQUEST,
    matches_suggestion: false,
    expires_at: "2026-10-19T13:00:00Z",
    t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
  },
  {
    kind: "applied",
    act_hash: ACT,
    call: {
      item: 0,
      step: 0,
      op: "attach_role_policy",
      account: SPOKE,
      region: "global",
      resource_arn: `arn:aws:iam::${SPOKE}:role/ci-deployer`,
      params: { PolicyArn: `arn:aws:iam::${SPOKE}:policy/wardensec/DenyAll` },
      session: SESSION,
      aws_request_id: "r-1",
      outcome: "ok",
    },
  },
]);

// ---- the estate's answers -------------------------------------------------------------------------------------

function estate(e: Estate): DefendCheckInput {
  const iamHub = new IAMClient({ region: HOME });
  const iamSpoke = new IAMClient({ region: HOME });
  mockClient(iamHub)
    .on(GetAccountAuthorizationDetailsCommand)
    .resolves({
      RoleDetailList: [
        role(HUB, "admin", "AROAHUBADMIN00000001"),
        ...(e.defendOn
          ? [
              role(HUB, "Wardensec-Defend-Act", "AROAHUBACT0000000001", {
                AssumeRolePolicyDocument: trustDoc(VERIFIER),
              }),
              role(HUB, "Wardensec-Defend-K8s", "AROAHUBK8S0000000001", {
                AssumeRolePolicyDocument: trustDoc(VERIFIER),
              }),
            ]
          : []),
      ],
      UserDetailList: [
        { UserName: "intruder", UserId: "AIDAINTRUDER00000001", Arn: INTRUDER, Path: "/", AttachedManagedPolicies: [] },
      ],
    })
    .on(SimulatePrincipalPolicyCommand)
    .callsFake((input: { PolicySourceArn: string; ActionNames: string[]; ResourceArns: string[] }) => ({
      EvaluationResults: input.ActionNames.flatMap((action) =>
        input.ResourceArns.map((resource) => ({
          EvalActionName: action,
          EvalResourceName: resource,
          EvalDecision:
            action === "lambda:UpdateFunctionCode" && [ADMIN, INTRUDER].includes(input.PolicySourceArn)
              ? "allowed"
              : "implicitDeny",
        })),
      ),
    }));
  mockClient(iamSpoke)
    .on(GetAccountAuthorizationDetailsCommand)
    .resolves({
      // Defend on: the act role also trusts someone else (drift). Defend off: the role is residue.
      RoleDetailList: [
        role(SPOKE, "Wardensec-Defend-Act", "AROASPOKEACT00000001", {
          AssumeRolePolicyDocument: trustDoc(VERIFIER, `arn:aws:iam::${SPOKE}:role/attacker`),
        }),
      ],
      UserDetailList: [],
    });
  const ec2 = new EC2Client({ region: HOME });
  mockClient(ec2)
    .on(DescribeInstancesCommand)
    .resolves({
      Reservations: [
        { Instances: [{ InstanceId: "i-0123456789abcdef0", Tags: [{ Key: "wardensec:isolated", Value: "x" }] }] },
      ],
    })
    .on(DescribeNetworkInterfacesCommand)
    .resolves({ NetworkInterfaces: [] });
  const ec2Hub = new EC2Client({ region: HOME });
  mockClient(ec2Hub)
    .on(DescribeInstancesCommand)
    .resolves({ Reservations: [] })
    .on(DescribeNetworkInterfacesCommand)
    .resolves({});
  const eks = new EKSClient({ region: HOME });
  const opsRole = `arn:aws:iam::${HUB}:role/ops`;
  mockClient(eks)
    .on(ListAccessEntriesCommand)
    .resolves({ accessEntries: [opsRole] })
    .on(DescribeAccessEntryCommand)
    .resolves({
      accessEntry: { principalArn: opsRole, username: "wardensec-admin", kubernetesGroups: [], tags: {} },
    });
  const org = new OrganizationsClient({ region: "us-east-1" });
  mockClient(org)
    .on(ListPoliciesForTargetCommand)
    .callsFake((input: { TargetId: string; Filter: string }) => ({
      Policies:
        input.TargetId === SPOKE && input.Filter === "SERVICE_CONTROL_POLICY"
          ? [{ Id: "p-hold0001" }]
          : input.TargetId === "r-abcd" && input.Filter === "SERVICE_CONTROL_POLICY"
            ? [{ Id: "p-FullAWSAccess" }]
            : [],
    }))
    .on(ListParentsCommand)
    .callsFake((input: { ChildId: string }) => ({
      Parents: [{ Id: input.ChildId === SPOKE ? "ou-abcd-11111111" : "r-abcd" }],
    }));
  const logs = new CloudWatchLogsClient({ region: HOME });
  mockClient(logs)
    .on(FilterLogEventsCommand)
    .resolves({
      events:
        e.tickAgoMs === null
          ? []
          : [
              {
                timestamp: NOW - e.tickAgoMs,
                ingestionTime: NOW - e.tickAgoMs,
                message: JSON.stringify({ v: 1, kind: "tick", healthy: true, failed: [] }),
              },
            ],
    });
  const s3 = new S3Client({ region: HOME });
  const objects = new Map(e.ledger.map((x, i) => [`wardensec/${INSTANCE}/${ledgerKey(i)}`, canon(x)]));
  mockClient(s3)
    .on(ListObjectVersionsCommand)
    .callsFake((input: { Prefix?: string }) => ({
      IsTruncated: false,
      Versions: [...objects.keys()]
        .filter((k) => k.startsWith(input.Prefix ?? ""))
        .map((Key) => ({ Key, VersionId: "v1", IsLatest: true, ETag: '"e"' })),
    }))
    .on(GetObjectCommand)
    .callsFake((input: { Key: string }) => {
      const text = objects.get(input.Key);
      if (text === undefined) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
      return { ETag: '"e"', Body: { transformToByteArray: async () => new TextEncoder().encode(text) } };
    });

  const k8s: K8sTransport = {
    get: (path) => {
      const items =
        path === "/apis/rbac.authorization.k8s.io/v1/clusterroles"
          ? [{ metadata: { name: "view", uid: "u-1" } }]
          : path === "/api/v1/pods"
            ? [{ metadata: { name: "web", uid: "pod-uid-1", labels: { app: "web" } } }]
            : [];
      return Promise.resolve({
        status: 200,
        bytes: 10,
        sha256: "0".repeat(64),
        body: { items, metadata: {} },
      } as never);
    },
  };

  const config: DefendConfig | null = e.defendOn
    ? {
        source: "record",
        by: "a".repeat(64),
        // Three days on: past the deployment's settle, so the hourly check reads no Defend role.
        since_ms: NOW - 3 * 86_400_000,
        classes: ["standard"] as never,
        scope: { accounts: [HUB, SPOKE], clusters: [`arn:aws:eks:${HOME}:${HUB}:cluster/${CLUSTER}`] },
        signed_scope: { accounts: [HUB, SPOKE], clusters: [`arn:aws:eks:${HOME}:${HUB}:cluster/${CLUSTER}`] },
        hold: [
          { account_id: HUB, mode: "account" },
          {
            account_id: SPOKE,
            mode: "organisation",
            policy_ids: { hold: "p-hold0001", hub: "p-hub00001", sts: "p-sts00001" },
          },
        ],
        release_keyset_sha256: "e".repeat(64),
        breakglass: [],
        protected: [],
        settings: {},
        settings_by: [],
      }
    : null;

  return {
    now: NOW,
    hub: HUB,
    home_region: HOME,
    mgmt_account: MGMT,
    config,
    accounts: [
      { account: HUB, regions: [HOME] },
      { account: SPOKE, regions: [HOME] },
    ],
    clusters: [{ account: HUB, region: HOME, cluster: CLUSTER, resident: true }],
    ports: {
      iam: (a) => (a === HUB ? iamHub : iamSpoke),
      ec2: (a) => (a === SPOKE ? ec2 : ec2Hub),
      eks: () => eks,
      organizations: () => org,
      k8s: async () => k8s,
    },
    logs,
    ledger: { s3: readOnlyDefendS3(s3), bucket: BUCKET, instance: INSTANCE },
    a17Path: async () => e.record,
    ...(e.trail === undefined ? {} : { trail: e.trail }),
  };
}

const codes = (r: { signals: readonly { code: string }[] }) => [...new Set(r.signals.map((s) => s.code))].sort();
const receipt = (r: { receipts: readonly { code: string; status: string }[] }, code: string) =>
  r.receipts.find((x) => x.code === code)?.status;

let n = 0;
function trailEvent(o: { key: string; issuer: string; source?: string; at: number }): TrailEvent {
  n++;
  const record = {
    eventVersion: "1.09",
    eventID: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`,
    eventTime: new Date(o.at).toISOString(),
    eventSource: "iam.amazonaws.com",
    eventName: "AttachRolePolicy",
    requestID: `req-${n}`,
    readOnly: false,
    recipientAccountId: SPOKE,
    userIdentity: {
      type: "AssumedRole",
      accessKeyId: o.key,
      sessionContext: {
        sessionIssuer: { type: "Role", arn: o.issuer, principalId: "AROAEXAMPLEEXAMPLE01", accountId: SPOKE },
        sourceIdentity: o.source ?? `wd-defend-${ACT.slice(0, 32)}`,
      },
    },
  };
  return {
    eventName: record.eventName,
    eventSource: record.eventSource,
    readOnly: "false",
    accessKeyId: o.key,
    cloudTrailEvent: JSON.stringify(record),
  };
}

describe("Defend off: residue, from the production reads", () => {
  it("raises DEFEND_RESIDUE for a leftover Defend role and an isolation tag, and writes no anchor", async () => {
    const r = await runDefendChecks(estate({ defendOn: false, tickAgoMs: null, ledger: [], record: null }));
    expect(r.enabled).toBe(false);
    expect(codes(r)).toEqual(["DEFEND_RESIDUE"]);
    const kinds = r.signals.map((s) => (s.facts as { kind: string }).kind).sort();
    expect(kinds).toEqual(["instance_isolated", "role"]);
    // The subject is AWS's id, never the name.
    expect(r.signals.map((s) => s.subject)).toContain("role:AROASPOKEACT00000001");
    expect(r.selfcheck?.gaps).toEqual([]);
    expect(receipt(r, "DEFEND_RESIDUE")).toBe("complete");
    expect(receipt(r, "DEFEND_VERIFIER_SILENT")).toBe("complete");
    expect(r.anchor).toBeNull();
    expect(r.audit).toBeNull();
  });

  it("counts a refused read as a gap, never a pass", async () => {
    const input = estate({ defendOn: false, tickAgoMs: null, ledger: [], record: null });
    const r = await runDefendChecks({ ...input, ports: { ...input.ports, iam: () => null } });
    expect(r.selfcheck?.gaps.some((g) => g.read === "iam" && g.reason === "no_session")).toBe(true);
    expect(receipt(r, "DEFEND_RESIDUE")).toBe("partial");
  });

  // the run folds at its start; the readback lands and Defend's stacks are made while the estate is read.
  it("asks the ledger again only when residue is found, and on by then it is no residue", async () => {
    const input = estate({ defendOn: false, tickAgoMs: null, ledger: [], record: null });
    let asked = 0;
    const ask = (now: boolean | null | "throw") => () => {
      asked++;
      return now === "throw" ? Promise.reject(new Error("AccessDenied")) : Promise.resolve(now);
    };
    const on = await runDefendChecks({ ...input, onNow: ask(true) });
    expect(codes(on)).toEqual([]);
    expect(receipt(on, "DEFEND_RESIDUE")).toBe("complete");
    expect(on.enabled).toBe(false);
    for (const now of [false, null, "throw"] as const) {
      expect(codes(await runDefendChecks({ ...input, onNow: ask(now) }))).toEqual(["DEFEND_RESIDUE"]);
    }
    expect(asked).toBe(4);
    const clean = { ...input, ports: { ...input.ports, iam: () => null, ec2: () => null } };
    await runDefendChecks({ ...clean, onNow: ask(true) });
    expect(asked).toBe(4);
  });
});

describe("Defend on: the self-check, the path and the audit, from a fixture estate", () => {
  const trailOf = (events: TrailEvent[]): DefendCheckInput["trail"] => [
    {
      account: SPOKE,
      region: "us-east-1",
      read: { status: "read", value: { from: "2026-10-19T11:00:00Z", to: "2026-10-19T14:00:00Z", events } },
    },
  ];

  it("raises every code v1.0 can raise in this estate, each registered and routed", async () => {
    const r = await runDefendChecks(
      estate({
        defendOn: true,
        tickAgoMs: null,
        ledger: OVERDUE_LEDGER,
        record: a17PathRecord(
          "2026-10-01T00:00:00Z",
          [ADMIN],
          null,
          targetArns(fixtureDeploymentPath({ partition: "aws", region: "eu-west-1", account: HUB })),
        ),
        trail: trailOf([
          // A Defend-role write under a key no entry holds.
          trailEvent({ key: "ASIAROGUEROGUEROGUE9", issuer: SESSION.role_arn, at: Date.parse("2026-10-19T12:05:00Z") }),
          // Defend's identity worn under another role.
          trailEvent({
            key: "ASIACICICICICICICIC1",
            issuer: `arn:aws:iam::${SPOKE}:role/ci`,
            at: Date.parse("2026-10-19T12:06:00Z"),
          }),
        ]),
      }),
    );
    expect(codes(r)).toEqual([
      "DEFEND_BREAKGLASS_UNSIGNED",
      "DEFEND_DRIFT",
      "DEFEND_GUARD_ABSENT",
      "DEFEND_IDENTITY_SPOOFED",
      "DEFEND_PATH_CHANGED",
      "DEFEND_REVERT_OVERDUE",
      "DEFEND_UNCONFIRMED",
      "DEFEND_UNLEDGERED_WRITE",
      "DEFEND_VERIFIER_SILENT",
    ]);
    for (const s of r.signals) {
      expect(isSelfCode(s.code), s.code).toBe(true);
      expect(selfCodeSpec(s.code as never).channel, s.code).toBeDefined();
    }
    // The drift is the spoke's act role trusting more than the verifier; the hub's roles trust only it.
    expect(r.signals.filter((s) => s.code === "DEFEND_DRIFT").map((s) => [s.account, s.subject])).toEqual([
      [SPOKE, "trust:Wardensec-Defend-Act"],
    ]);
    // The spoke's guard walk found the hold policy and not the STS one.
    expect(r.signals.find((s) => s.code === "DEFEND_GUARD_ABSENT")?.facts).toEqual({
      policy_ids_signed: true,
      hold_on_path: true,
      sts_on_path: false,
    });
    // One identity joined who can change the verifier; the finding counts, it never names.
    expect(r.signals.find((s) => s.code === "DEFEND_PATH_CHANGED")).toEqual({
      code: "DEFEND_PATH_CHANGED",
      account: HUB,
      subject: "defend.path",
      facts: { added: 1, removed: 0 },
    });
    expect(receipt(r, "DEFEND_PATH_CHANGED")).toBe("complete");
  });

  // CONTAIN_SLOW, from the undo ledger this run reads.
  it("raises CONTAIN_SLOW for a signed plan whose now tranche the verifier took and never brought to rest", async () => {
    const plan = "e".repeat(64);
    const stalled = sealed([
      {
        kind: "plan_accepted",
        act_hash: plan,
        expires_at: "2026-10-19T12:15:00Z",
        plan: {
          plan_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
          case_id: "c".repeat(64),
          tranche: "now",
          steps: [1],
          apply_at: "2026-10-19T12:00:00Z",
        },
      },
    ]);
    const r = await runDefendChecks(estate({ defendOn: true, tickAgoMs: 0, ledger: stalled, record: null }));
    expect(r.signals.filter((s) => s.code === "CONTAIN_SLOW")).toEqual([
      {
        code: "CONTAIN_SLOW",
        account: HUB,
        subject: `plan.${plan.slice(0, 12)}`,
        facts: { waited_s: 7200, step: 1, why: "running", throttle_s: 0 },
      },
    ]);
    expect(receipt(r, "CONTAIN_SLOW")).toBe("complete");
    const quiet = await runDefendChecks(estate({ defendOn: true, tickAgoMs: 0, ledger: OVERDUE_LEDGER, record: null }));
    expect(quiet.signals.some((s) => s.code === "CONTAIN_SLOW")).toBe(false);
    expect(receipt(quiet, "CONTAIN_SLOW")).toBe("complete");
    // A ledger the run could not read says nothing either way.
    const unread = await runDefendChecks({
      ...estate({ defendOn: true, tickAgoMs: 0, ledger: stalled, record: null }),
      ledger: null,
    });
    expect(receipt(unread, "CONTAIN_SLOW")).toBe("unobserved");
  });

  it("pages a silent verifier within one run and writes its tick age into the anchor", async () => {
    const r = await runDefendChecks(estate({ defendOn: true, tickAgoMs: null, ledger: OVERDUE_LEDGER, record: null }));
    const silent = r.signals.filter((s) => s.code === "DEFEND_VERIFIER_SILENT");
    expect(silent).toEqual([{ code: "DEFEND_VERIFIER_SILENT", account: HUB, subject: "defend.tick" }]);
    expect(selfCodeSpec("DEFEND_VERIFIER_SILENT")).toMatchObject({ band: ["critical", "critical"], channel: "pager" });
    expect(r.anchor).toEqual({
      head_seq: 1,
      head_hash: OVERDUE_LEDGER[1]?.hash,
      live: 1,
      applied_24h: 1,
      reverted_24h: 0,
      // the anchor counts refusals too.
      refused_24h: 0,
      revert_overdue: 1,
      paused: false,
      tick_age_s: SILENT_TICK_AGE_S,
    });
    expect(DefendAnchor.parse(r.anchor)).toEqual(r.anchor);
    // Without A17's record the path is not compared, and says so.
    expect(receipt(r, "DEFEND_PATH_CHANGED")).toBe("unobserved");
  });

  // review: the sweep's Defend checks read the stored contain timelines and hold Warden's own detect-to-plan to its
  // promise; a read that does not complete is unobserved, never a pass.
  it("raises CONTAIN_PIPELINE_SLOW from the stored contain timelines, and holds it unobserved when unread", async () => {
    const base = estate({ defendOn: true, tickAgoMs: 120_000, ledger: [], record: null });
    const slow = timeline({ t: { t1: 0, t4: 200 } });
    const r = await runDefendChecks({
      ...base,
      now: (slow.marks.t4 ?? 0) + 3_600_000,
      timelines: () => Promise.resolve([timelineText(slow)]),
    });
    expect(r.signals.filter((s) => s.code === "CONTAIN_PIPELINE_SLOW")).toEqual([
      expect.objectContaining({ code: "CONTAIN_PIPELINE_SLOW", account: HUB, subject: "contain.pipeline" }),
    ]);
    expect(receipt(r, "CONTAIN_PIPELINE_SLOW")).toBe("complete");
    // A drill is left out; a record that does not parse exactly is not drawn.
    expect(pipelineSamples([timelineText(timeline({ drill: true })), "{}"])).toEqual([
      expect.objectContaining({ drill: true }),
    ]);
    const unread = await runDefendChecks({ ...base, timelines: () => Promise.reject(new Error("AccessDenied")) });
    expect(receipt(unread, "CONTAIN_PIPELINE_SLOW")).toBe("unobserved");
    expect(defendUnobserved("log").map((x) => x.code)).toContain("CONTAIN_PIPELINE_SLOW");
  });

  it("reads a healthy tick by its ingestion time, and raises nothing for it", async () => {
    const r = await runDefendChecks(
      estate({
        defendOn: true,
        tickAgoMs: 120_000,
        ledger: [],
        record: a17PathRecord(
          "2026-10-01T00:00:00Z",
          [ADMIN, INTRUDER],
          null,
          targetArns(fixtureDeploymentPath({ partition: "aws", region: "eu-west-1", account: HUB })),
        ),
      }),
    );
    expect(codes(r)).not.toContain("DEFEND_VERIFIER_SILENT");
    expect(codes(r)).not.toContain("DEFEND_PATH_CHANGED");
    expect(r.anchor).toMatchObject({ tick_age_s: 120, head_seq: null, live: 0, revert_overdue: 0 });
    expect(receipt(r, "DEFEND_VERIFIER_SILENT")).toBe("complete");
  });

  it("leaves the tick age unknown, not silent, when the echo group could not be read", async () => {
    const r = await runDefendChecks({
      ...estate({ defendOn: true, tickAgoMs: 0, ledger: [], record: null }),
      logs: null,
    });
    expect(r.anchor?.tick_age_s).toBeNull();
    expect(codes(r)).not.toContain("DEFEND_VERIFIER_SILENT");
    expect(receipt(r, "DEFEND_VERIFIER_SILENT")).toBe("unobserved");
  });

  it("reports PROTECTION_SQUATTED's missing protected set as a gap, and C10's missing trail as partial", async () => {
    const r = await runDefendChecks(estate({ defendOn: true, tickAgoMs: 0, ledger: [], record: null }));
    expect(receipt(r, "PROTECTION_SQUATTED")).toBe("unobserved");
    expect(receipt(r, "DEFEND_UNLEDGERED_WRITE")).toBe("partial");
  });
});

describe("the hourly log run", () => {
  it("keeps only the audit: no estate reads, no path comparison, and a silent verifier still pages", async () => {
    const input = estate({ defendOn: true, tickAgoMs: null, ledger: OVERDUE_LEDGER, record: null });
    const untouched = () => {
      throw new Error("the log run read the estate");
    };
    const r = await runDefendChecks({
      ...input,
      profile: "log",
      ports: { iam: untouched, ec2: untouched, eks: untouched, organizations: untouched, k8s: untouched },
    });
    expect(r.selfcheck).toBeNull();
    expect(codes(r)).toEqual(["DEFEND_REVERT_OVERDUE", "DEFEND_VERIFIER_SILENT"]);
    expect(r.receipts.map((x) => x.code)).not.toContain("DEFEND_PATH_CHANGED");
    expect(r.anchor?.tick_age_s).toBe(SILENT_TICK_AGE_S);
  });
});

// A proof with no result holds every Defend code; a proof out of time stops its reads.
describe("a Defend proof that gives no result, or runs out of time", () => {
  it("is held as unobserved for every code the profile covers, never resolved", () => {
    const full = defendUnobserved("full");
    expect(full.map((r) => r.code).sort()).toEqual([...DEFEND_ESTATE_CODES, ...DEFEND_AUDIT_CODES].sort());
    expect(full.every((r) => r.status === "unobserved" && r.sentence !== null)).toBe(true);
    expect(defendUnobserved("log").map((r) => r.code)).toEqual([...DEFEND_AUDIT_CODES]);
    // Every code a completed proof answers for is among them, on each profile.
    for (const profile of ["full", "log"] as const) {
      // adds DEFEND_VERDICT_SPLIT to the audit half, on both profiles; it also adds CONTAIN_PIPELINE_SLOW, read
      // from the stored contain timelines every run; CONTAIN_SLOW, from the ledger; DEFEND_DEPLOYING, every run;
      // DEFEND_CONFIRM_UNSUBSCRIBED, read from the confirm topic's subscriptions every run.
      expect(DEFEND_ESTATE_CODES.length + DEFEND_AUDIT_CODES.length).toBe(16);
      expect(defendUnobserved(profile).length).toBe(profile === "log" ? 10 : 16);
    }
  });

  it("stops every read once its signal ends: the verifier's silence and an overdue revert are unobserved, not passed", async () => {
    const input = estate({ defendOn: true, tickAgoMs: 0, ledger: [], record: null });
    const stop = new AbortController();
    stop.abort();
    const r = await runDefendChecks({ ...input, signal: stop.signal });
    expect(receipt(r, "DEFEND_VERIFIER_SILENT")).toBe("unobserved");
    expect(receipt(r, "DEFEND_REVERT_OVERDUE")).toBe("unobserved");
    expect(receipt(r, "DEFEND_PATH_CHANGED")).toBe("unobserved");
    expect(r.anchor?.tick_age_s).toBeNull();
    expect(codes(r)).not.toContain("DEFEND_VERIFIER_SILENT");
  });
});

describe("the anchor and A17's record", () => {
  it("is an optional block of the run ledger record", () => {
    expect(RunLedgerRecord.shape.defend.safeParse(undefined).success).toBe(true);
  });

  it("keeps A17's record at one key outside every run object, and parses only the declared shape", () => {
    expect(stateKeys.a17Path(INSTANCE)).toBe("wardensec/prod/setup/a17-path.json");
    const rec = a17PathRecord("2026-10-01T00:00:00Z", [INTRUDER, ADMIN, ADMIN], null);
    expect(rec.named).toEqual([ADMIN, INTRUDER]);
    expect(A17PathRecord.parse(rec)).toEqual(rec);
    expect(A17PathRecord.safeParse({ ...rec, extra: 1 }).success).toBe(false);
  });
});

// the verdict recompute on the production path. runDefendChecks reads the real undo ledger and judges each accepted
// request again with the verifier's own checks against the keeper set the authority fold gave at its anchor; the anchor
// block carries refused_24h.
describe("the verdict recompute and the anchor's refusals (DF-S52)", () => {
  const log = (input: DefendCheckInput) => {
    const untouched = () => {
      throw new Error("the log run read the estate");
    };
    return {
      ...input,
      profile: "log" as const,
      ports: { iam: untouched, ec2: untouched, eks: untouched, organizations: untouched, k8s: untouched },
    };
  };

  it("raises DEFEND_VERDICT_SPLIT when the keeper set at the anchor does not accept what the verifier accepted", async () => {
    const asked: unknown[] = [];
    const input = log(estate({ defendOn: true, tickAgoMs: 0, ledger: OVERDUE_LEDGER, record: null }));
    const r = await runDefendChecks({
      ...input,
      recompute: {
        instance_id: INSTANCE,
        anchors: (a) => {
          asked.push(a);
          return {
            kind: "roster",
            roster: {
              keepers: [],
              party: { rp_id: "x", origin: "https://x" },
              instance_id: INSTANCE,
              read: () => null,
              defend_marks: new Map(),
            },
          };
        },
      },
    });
    expect(asked).toEqual([{ seq: ANCHOR.seq, hash: ANCHOR.hash, at_ms: Date.parse("2026-10-19T12:00:00Z") }]);
    const split = r.signals.filter((s) => s.code === "DEFEND_VERDICT_SPLIT");
    expect(split).toHaveLength(1);
    expect(split[0]).toMatchObject({ account: HUB, subject: `act:${ACT.slice(0, 12)}` });
    expect(receipt(r, "DEFEND_VERDICT_SPLIT")).toBe("complete");
    expect(r.recompute).toMatchObject({ accepted: 1, recomputed: 1, unproven: 0 });
  });

  it("holds the code as partial when no keeper set can be folded, and counts refusals in the anchor", async () => {
    const refusedAt = sealEntry(
      { kind: "refused", act_hash: "a".repeat(64), refusal: "signature" },
      { seq: (OVERDUE_LEDGER.at(-1) as DefendEntry).seq, hash: (OVERDUE_LEDGER.at(-1) as DefendEntry).hash },
      { verifier_build: "b".repeat(64), at: "2026-10-19T13:30:00Z", authority_anchor: ANCHOR },
    );
    const r = await runDefendChecks(
      log(estate({ defendOn: true, tickAgoMs: 0, ledger: [...OVERDUE_LEDGER, refusedAt], record: null })),
    );
    expect(codes(r)).not.toContain("DEFEND_VERDICT_SPLIT");
    expect(receipt(r, "DEFEND_VERDICT_SPLIT")).toBe("partial");
    expect(r.anchor?.refused_24h).toBe(1);
    expect(DefendAnchor.parse(r.anchor)).toEqual(r.anchor);
  });

  it("is unobserved when the ledger was not read, and complete while Defend is off", async () => {
    const r = await runDefendChecks({
      ...log(estate({ defendOn: true, tickAgoMs: 0, ledger: [], record: null })),
      ledger: null,
    });
    expect(receipt(r, "DEFEND_VERDICT_SPLIT")).toBe("unobserved");
    const off = await runDefendChecks(estate({ defendOn: false, tickAgoMs: null, ledger: [], record: null }));
    expect(receipt(off, "DEFEND_VERDICT_SPLIT")).toBe("complete");
  });
});

// ---- the S3 gateway path, re-checked by the self-check step on every full sweep ---------------------------------

const PATH_TABLE = "rtb-0aaaaaaaaaaaaaaa1";
const PATH_S3 = "vpce-0aaaaaaaaaaaaaaa1";
const PATH_SUBNET = "subnet-0aaaaaaaaaaaaaaa1";
const PATH_NODE = "i-0aaaaaaaaaaaaaaa1";
const PATH_ENI = (n: number) => `eni-0${String(n).padStart(16, "0")}`;

// The hub created its S3 endpoint on one table; behind it, Warden's node and a customer's Lambda.
function pathClients(refuseInterfaces: boolean): { clients: S3PathClients; ec2Calls: string[] } {
  const ec2Calls: string[] = [];
  const answer = (command: object): unknown => {
    const op = command.constructor.name.replace(/Command$/, "");
    ec2Calls.push(op);
    if (op === "DescribeRouteTables") {
      return { RouteTables: [{ RouteTableId: PATH_TABLE, Associations: [{ SubnetId: PATH_SUBNET }] }] };
    }
    if (op === "DescribeNetworkInterfaces") {
      if (refuseInterfaces) {
        throw Object.assign(new Error("not authorized"), {
          name: "UnauthorizedOperation",
          $metadata: { httpStatusCode: 403 },
        });
      }
      return {
        NetworkInterfaces: [
          {
            NetworkInterfaceId: PATH_ENI(1),
            SubnetId: PATH_SUBNET,
            InterfaceType: "interface",
            Attachment: { InstanceId: PATH_NODE },
            Groups: [],
          },
          {
            NetworkInterfaceId: PATH_ENI(2),
            SubnetId: PATH_SUBNET,
            InterfaceType: "lambda",
            Groups: [{ GroupId: "sg-0ddddddddddddddd1" }],
          },
        ],
      };
    }
    if (op === "DescribeInstances") {
      return {
        Reservations: [
          {
            Instances: [
              {
                InstanceId: PATH_NODE,
                Tags: [
                  { Key: "eks:cluster-name", Value: "prod" },
                  { Key: "eks:nodegroup-name", Value: "wardensec" },
                ],
              },
            ],
          },
        ],
      };
    }
    if (op === "DescribeVpcEndpoints") {
      return {
        VpcEndpoints: [
          {
            VpcEndpointId: PATH_S3,
            VpcEndpointType: "Gateway",
            ServiceName: `com.amazonaws.${ESTATE_REGION}.s3`,
            State: "available",
            RouteTableIds: [PATH_TABLE],
          },
        ],
      };
    }
    throw new Error(`unexpected EC2 call ${op}`);
  };
  const clients: S3PathClients = {
    ec2: {
      // An answer as a promise, a throw as its rejection.
      send: (command: object) => new Promise((resolve) => resolve(answer(command))),
    },
    cfn: {
      describeStacks: () =>
        Promise.resolve({
          items: [
            {
              stackName: "wardensec-hub",
              parameters: [
                { key: "ClusterName", value: "prod" },
                { key: "RouteTableIds", value: PATH_TABLE },
                { key: "ReuseS3EndpointId", value: "" },
                { key: "ReuseEndpointIds", value: "" },
                { key: "OrgId", value: "o-abcdefghij" },
              ],
              outputs: [{ key: "VpceIds", value: PATH_S3, exportName: null }],
            } as never,
          ],
          next: null,
        }),
      describeStackResources: (_stack, logical) =>
        Promise.resolve([
          {
            logicalResourceId: logical,
            physicalResourceId: "sg-0aaaaaaaaaaaaaaa1",
            resourceType: "AWS::EC2::SecurityGroup",
            resourceStatus: "CREATE_COMPLETE",
          },
        ]),
    },
  };
  return { clients, ec2Calls };
}

async function sweepWithPath(seam: S3PathClients | undefined, seed: string) {
  const fixture = makeOfflineEstate();
  const paths = makeEstate({
    modelsLock: null,
    namespace: "scan-system",
    config: `instance_id: prod\nnamespace: scan-system\n${ESTATE_CONFIG_YAML}`,
  });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(fixture.clock, fixture.scenario);
  // The scan CronJob, where the run reads the node group it is placed on.
  const ns = config.config.namespace;
  fixture.transport.set(`/apis/batch/v1/namespaces/${ns}/cronjobs`, workloads().cronjobs);
  const asked: { account: string; region: string }[] = [];
  const deps = fixture.deps(1);
  return {
    asked,
    calls: fixture.transport.calls,
    result: await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: { ...ENV, HOSTNAME: "wardensec-12345678-abcde" },
      paths,
      clock: fixture.clock,
      random: deterministicRandom(seed),
      ...buildStages(
        seam === undefined
          ? deps
          : {
              ...deps,
              s3Path: (_ctx, hub) => {
                asked.push(hub);
                return seam;
              },
            },
      ),
    }),
  };
}

describe("the self-check step re-checks the S3 gateway path the install created", () => {
  it("raises VPCE_PATH_FOREIGN_INTERFACE for a customer's Lambda behind the endpoint, and not for Warden's node", async () => {
    const { clients, ec2Calls } = pathClients(false);
    const { result, asked, calls } = await sweepWithPath(clients, "s3-path");
    const paths = calls.map((c) => c.path);
    expect(paths).toEqual(
      expect.arrayContaining([
        "/apis/batch/v1/namespaces/scan-system/jobs",
        "/api/v1/namespaces/scan-system/pods",
        "/apis/batch/v1/namespaces/scan-system/cronjobs",
      ]),
    );
    expect(paths.some((p) => p.includes("/namespaces/prod/"))).toBe(false);
    expect(asked).toEqual([{ account: ESTATE_HUB, region: ESTATE_REGION }]);
    expect(ec2Calls).toContain("DescribeInstances");
    const raised = result.artifacts.findings.filter((f) => f.facts.code === "VPCE_PATH_FOREIGN_INTERFACE");
    expect(raised.map((f) => [f.facts.subject, f.facts.basis, f.severity.assigned])).toEqual([
      [PATH_ENI(2), "groups_not_own", "high"],
    ]);
    // The node group came from the scan CronJob, so the node's interface was judged, not left as a gap.
    const own = result.artifacts.receipts.filter(
      (r) => r.collector === "selfcheck" && r.region === ESTATE_REGION && r.status !== "OK",
    );
    expect(own).toEqual([]);
  }, 90_000);

  it("leaves a refused interface read as a gap on the self-check receipt, never the code", async () => {
    const { clients } = pathClients(true);
    const { result } = await sweepWithPath(clients, "s3-path-refused");
    expect(result.artifacts.findings.some((f) => f.facts.code === "VPCE_PATH_FOREIGN_INTERFACE")).toBe(false);
    const gap = result.artifacts.receipts.find(
      (r) => r.collector === "selfcheck" && (r.expected_actions_denied ?? []).includes("ec2:DescribeNetworkInterfaces"),
    );
    expect(gap?.status).toBe("PARTIAL");
  }, 90_000);

  it("makes no S3 path read when the run has no seam for it", async () => {
    const { result } = await sweepWithPath(undefined, "s3-path-none");
    expect(result.artifacts.findings.some((f) => f.facts.code === "VPCE_PATH_FOREIGN_INTERFACE")).toBe(false);
  }, 90_000);
});
