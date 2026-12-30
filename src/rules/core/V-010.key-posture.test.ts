import { describe, expect, it } from "vitest";
import type { RawPage } from "../../collectors/aws/types.js";
import { renderFinding } from "../../console/pages/finding.js";
import { renderFindings } from "../../console/pages/findings.js";
import { countOpenFindings } from "../../model/finding-counts.js";
import { type CollectorReceipt, Coverage, type EvidenceRecord, type JsonValue, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { newGlobRegistries } from "../../normalise/globs.js";
import { HandleTable } from "../../normalise/handles.js";
import { emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";

import { DashboardFinding } from "../../render/dashboard-types.js";
import { keyPostureWords } from "../../render/key-posture.js";
import { dashboardFinding, unobservedCause, whatSegments } from "../../run/digest.js";
import { ScopeJoin } from "../../run/pages.js";
import {
  ACCOUNT,
  baseInput,
  control,
  healthyReceipts,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt,
} from "../__fixtures__/estate.js";
import {
  dropField,
  inputPairs,
  type ReadDimension,
  supplyField,
  traceFields,
} from "../__fixtures__/posture-dimensions.js";
import {
  envelopeDimensions,
  grantWitnesses,
  postureInputs,
  registeredDimensions,
} from "../__fixtures__/posture-inputs.js";
import { outputCorpus } from "../__fixtures__/posture-mutations.js";
import { combinedReceipt, iamCollectorApis, receiptValue, receiptVariants } from "../__fixtures__/posture-receipts.js";
import { catalogEntry, loadCatalog } from "../catalog.js";
import { collectorForNeed, RuleCtxInput } from "../ctx.js";
import { ADMIN_KEY_MFA, unreadIamInputs } from "../iam/key-posture.js";
import { runDetection } from "../index.js";
import type { IamPostureEvidence } from "../types.js";
import { V010 } from "./V-010.js";

const USER = "fixture-operator";
const USER_ID = `AIDA${"X".repeat(16)}`;
const ARN = `arn:aws:iam::${ACCOUNT}:user/teams/${USER}`;
const USER_CREATED = "2024-01-01T00:00:00Z";
const KEY_CREATED = "2024-02-01T00:00:00Z";
const GENERATED = new Date(Date.parse(NOW) - 3600_000).toISOString();
const MFA = "aws:MultiFactorAuthPresent";
const MFA_ACTIONS = ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice"];
const grant = { Effect: "Allow", Action: "*", Resource: "*" };
const mfaAdmin = { ...grant, Condition: { Bool: { [MFA]: true } } };
const self = [
  { Effect: "Allow", Action: MFA_ACTIONS[0], Resource: `arn:aws:iam::${ACCOUNT}:mfa/\${aws:username}` },
  { Effect: "Allow", Action: MFA_ACTIONS[1], Resource: ARN },
];
const doc = (...statements: unknown[]) => ({ Version: "2012-10-17", Statement: statements });
const deny = (op: string) => ({
  Effect: "Deny",
  Action: MFA_ACTIONS,
  Resource: "*",
  Condition: { [op]: { [MFA]: false } },
});

const readAxes = [
  "inline",
  "managed",
  "groupPolicy",
  "membership",
  "report",
  "lastUsed",
  "sibling",
  "keyStatus",
] as const;
type ReadAxis = (typeof readAxes)[number];
type TableRow = Record<ReadAxis, boolean> & {
  key: "active" | "inactive";
  grants: number;
};
const statuses = ["Active", "Inactive", "Expired", "Unsupported"] as const;
const uses = ["used", "never", "unread"] as const;
type Use = (typeof uses)[number];
const apiUse = (use: Use) =>
  use === "used"
    ? { LastUsedDate: KEY_CREATED, ServiceName: "sts" }
    : use === "never"
      ? { ServiceName: "N/A", Region: "N/A" }
      : undefined;
const reportUse = (use: Use) => (use === "used" ? KEY_CREATED : use === "never" ? "N/A" : undefined);

const inlineGrant = 1;
const managedGrant = 2;
const groupGrant = 4;
const fixtureFields = postureInputs();
const receiptPaths = fixtureFields.filter((d) => d.kind === "receipt").map((d) => d.path.slice("input.".length));
const scoped = { ...grant, Action: "s3:GetObject" };
const denyAdminRead = { Effect: "Deny", Action: "iam:GetAccountAuthorizationDetails", Resource: "*" };
const EMPTY_BOARD = emptyDashboardInput();

interface Options {
  attachments?: readonly boolean[];
  groupAttachments?: readonly boolean[];
  attachmentUnread?: boolean;
  memberOrg?: boolean;
  unreadAccountInventory?: boolean;
  parentChain?: "complete" | "partial" | "failed";
  unresolvedPath?: boolean;
  otherParentRefused?: boolean;
  pathRoot?: string;
  unreadRootInventory?: boolean;
  hierarchy?: readonly ("deny" | "allow" | "allow-only" | "unread" | "deny-admin")[];
  disabledScp?: boolean;
  customerManaged?: boolean;
  mfa?: boolean;
  recentConsole?: boolean;
  versions?: { id: string; marked?: boolean; admin?: boolean }[];
  defaultId?: string;
  reported?: readonly [boolean, boolean];
  slot1?: Use;
  slot2?: Use;
  keyUse?: Use;
  siblingUse?: Use;
  firstStatus?: string;
  fields?: (read: ReadDimension) => void;
  missing?: ReadDimension;
  present?: ReadDimension;
  schema?: ReturnType<typeof postureInputs>;
  envelopes?: (fields: ReadDimension[]) => void;
  identityDeny?: boolean;
  statements?: readonly unknown[];
  group?: boolean;
  boundary?: "allow" | "restrictive" | "missing" | "narrow" | "deny-admin";
  org?:
    | "allow"
    | "root"
    | "account"
    | "ou"
    | "missing"
    | "unproven"
    | "missingPoliciesPage"
    | "truncatedRootDeny"
    | "missingTargetsPage"
    | "malformedRootTypes";
  unreadArn?: boolean;
  absentReport?: boolean;
  absentKeyInventory?: boolean;
  secondKeyStatus?: string;
  active?: boolean;
  iamReceipt?: CollectorReceipt;
  iamPartial?: boolean;
  policyVersionRefused?: boolean;
  corrupt?: boolean;
  managedUnread?: boolean;
  unreadAttachment?: boolean;
  managedRead?: "allow" | "local" | "other";
  groupList?: unknown;
  version?: "2008-10-17" | "omitted";
  generated?: string;
  reportCreated?: string;
  reportKeyDate?: string;
  staleDefault?: boolean;
}

function assess(o: Options = {}, rowInput?: TableRow) {
  const keyed = keyedHasher();
  const handles = new HandleTable({ rng: seededRng(17) });
  const registries = newGlobRegistries();
  const rejected = new Map<string, readonly string[]>();
  const evidence: EvidenceRecord[] = [];
  const source = (api: string, request: RawPage["source"]["request"] = {}) => ({
    account: ACCOUNT,
    region: "global" as const,
    api,
    page: 1,
    request,
    response_sha256: sha256Hex(api),
  });
  const add = (kind: EvidenceRecord["kind"], raw: unknown, api: string, account = ACCOUNT) => {
    const r = normaliseEvidence(kind, raw, {
      run_id: RUN_ID,
      account,
      region: "global",
      observed_at: NOW,
      source: source(api),
      handles,
      keyed,
      globs: registries,
    });
    if (!r.ok) throw new Error(`fixture ${kind} was rejected`);
    if (r.dropped.length > 0) rejected.set(r.record.eid, r.dropped);
    evidence.push(r.record);
  };
  const policy = {
    ...(o.version === "omitted" ? {} : { Version: o.version ?? "2012-10-17" }),
    Statement: o.statements ?? [grant],
  };
  const boundaryArn = `arn:aws:iam::${ACCOUNT}:policy/example-boundary`;
  const managedArn = o.customerManaged
    ? `arn:aws:iam::${ACCOUNT}:policy/example-managed`
    : "arn:aws:iam::aws:policy/AdministratorAccess";
  add(
    "iam.user",
    {
      UserName: USER,
      UserId: USER_ID,
      Arn: ARN,
      CreateDate: USER_CREATED,
      ...(rowInput
        ? {
            GroupList: rowInput.membership ? ["example-operators"] : {},
            AttachedManagedPolicies: [{ PolicyArn: managedArn }],
            UserPolicyList: rowInput.inline
              ? [
                  {
                    PolicyName: "fixture-policy",
                    PolicyDocument: doc(
                      rowInput.grants & inlineGrant ? grant : scoped,
                      ...(o.identityDeny ? [deny("BoolIfExists")] : []),
                    ),
                  },
                ]
              : [{}],
          }
        : o.group
          ? { GroupList: ["example-operators"] }
          : o.managedUnread || o.staleDefault
            ? { AttachedManagedPolicies: [{ PolicyArn: managedArn }] }
            : { UserPolicyList: [{ PolicyName: "fixture-policy", PolicyDocument: policy }] }),
      ...(o.unreadAttachment || o.managedRead ? { AttachedManagedPolicies: [{ PolicyArn: managedArn }] } : {}),
      ...(o.attachments
        ? { AttachedManagedPolicies: o.attachments.map((read) => (read ? { PolicyArn: managedArn } : {})) }
        : {}),
      ...(o.groupList === undefined ? {} : { GroupList: o.groupList }),
      ...(o.boundary === undefined ? {} : { PermissionsBoundary: { PermissionsBoundaryArn: boundaryArn } }),
    },
    "iam:GetAccountAuthorizationDetails",
  );
  if (o.group || rowInput?.groupPolicy)
    add(
      "iam.group",
      {
        GroupName: "example-operators",
        GroupId: `AGPA${"Y".repeat(16)}`,
        Arn: `arn:aws:iam::${ACCOUNT}:group/example-operators`,
        ...(o.groupAttachments
          ? { AttachedManagedPolicies: o.groupAttachments.map((read) => (read ? { PolicyArn: managedArn } : {})) }
          : {}),
        GroupPolicyList: [
          {
            PolicyName: "fixture-group-policy",
            PolicyDocument: rowInput ? doc(rowInput.grants & groupGrant ? grant : scoped) : policy,
          },
        ],
      },
      "iam:GetAccountAuthorizationDetails",
    );
  if (!o.absentKeyInventory)
    add(
      "iam.access_key",
      {
        AccessKeyId: `AKIA${"Z".repeat(16)}`,
        UserId: USER_ID,
        UserName: USER,
        CreateDate: KEY_CREATED,
        Status:
          rowInput?.keyStatus === false
            ? "Unsupported"
            : o.active === false || rowInput?.key === "inactive"
              ? "Inactive"
              : "Active",
        ...(o.firstStatus ? { Status: o.firstStatus } : {}),
        ...(o.keyUse ? { AccessKeyLastUsed: apiUse(o.keyUse) } : {}),
        ...(rowInput?.lastUsed
          ? {
              AccessKeyLastUsed:
                rowInput.key === "inactive"
                  ? { LastUsedDate: KEY_CREATED, ServiceName: "sts" }
                  : { ServiceName: "N/A", Region: "N/A" },
            }
          : {}),
      },
      "iam:ListAccessKeys",
    );
  if (o.secondKeyStatus !== undefined || rowInput)
    add(
      "iam.access_key",
      {
        AccessKeyId: `AKIA${"Y".repeat(16)}`,
        UserId: USER_ID,
        UserName: USER,
        CreateDate: USER_CREATED,
        Status: o.secondKeyStatus ?? (rowInput?.sibling ? "Expired" : "Unsupported"),
        ...(o.siblingUse ? { AccessKeyLastUsed: apiUse(o.siblingUse) } : {}),
      },
      "iam:ListAccessKeys",
    );
  if (!o.absentReport && rowInput?.report !== false)
    add(
      "iam.credential_report",
      {
        arn: ARN,
        GeneratedTime: o.generated ?? GENERATED,
        user_creation_time: o.reportCreated ?? USER_CREATED,
        mfa_active: o.mfa ?? false,
        ...(o.recentConsole ? { password_enabled: true, password_last_used: GENERATED } : {}),
        access_key_1_active: o.active !== false && rowInput?.key !== "inactive",
        ...(rowInput ? { access_key_1_last_used_date: rowInput.key === "inactive" ? "N/A" : KEY_CREATED } : {}),
        access_key_1_last_rotated: o.active === false ? "N/A" : (o.reportKeyDate ?? KEY_CREATED),
        access_key_2_active: false,
        access_key_2_last_rotated: o.secondKeyStatus === "Active" ? USER_CREATED : "N/A",
        ...(o.firstStatus ? { access_key_1_active: o.firstStatus === "Active" } : {}),
        ...(o.secondKeyStatus ? { access_key_2_active: o.secondKeyStatus === "Active" } : {}),
        ...(o.reported
          ? {
              access_key_1_active: o.reported[0],
              access_key_2_active: o.reported[1],
              access_key_2_last_rotated: o.reported[1] ? USER_CREATED : "N/A",
            }
          : {}),
        ...(o.slot1 ? { access_key_1_last_used_date: reportUse(o.slot1) } : {}),
        ...(o.slot2 ? { access_key_2_last_used_date: reportUse(o.slot2) } : {}),
      },
      "iam:GetCredentialReport",
    );
  if (o.boundary !== undefined && o.boundary !== "missing")
    add(
      "iam.policy",
      {
        PolicyId: `ANPA${"T".repeat(16)}`,
        Arn: boundaryArn,
        DefaultVersionId: "v2",
        PolicyVersionList: [
          {
            VersionId: "v2",
            IsDefaultVersion: true,
            Document:
              o.boundary === "narrow"
                ? doc({ ...grant, Action: [...MFA_ACTIONS, "iam:GetAccountAuthorizationDetails"] })
                : o.boundary === "allow"
                  ? doc(grant)
                  : doc(grant, o.boundary === "deny-admin" ? denyAdminRead : deny("BoolIfExists")),
          },
        ],
      },
      "iam:GetAccountAuthorizationDetails",
    );
  if (o.managedRead !== undefined || rowInput?.managed)
    add(
      "iam.policy",
      {
        PolicyId: `ANPA${"M".repeat(16)}`,
        Arn: managedArn,
        DefaultVersionId: o.defaultId ?? "v2",
        PolicyVersionList: [
          {
            VersionId: "v2",
            IsDefaultVersion: true,
            Document: rowInput
              ? doc(rowInput.grants & managedGrant ? grant : scoped)
              : o.managedRead === "allow"
                ? doc(grant)
                : doc(deny("BoolIfExists")),
          },
        ],
        ...(o.versions
          ? {
              PolicyVersionList: o.versions.map((v) => ({
                VersionId: v.id,
                IsDefaultVersion: v.marked,
                Document: doc(v.admin ? grant : scoped),
              })),
            }
          : {}),
      },
      "iam:GetAccountAuthorizationDetails",
      o.managedRead === "other" ? OTHER_ACCOUNT : ACCOUNT,
    );

  if (o.staleDefault)
    add(
      "iam.policy",
      {
        PolicyId: `ANPA${"D".repeat(16)}`,
        Arn: managedArn,
        DefaultVersionId: o.defaultId ?? "v2",
        PolicyVersionList: [{ VersionId: "v1", Document: doc(grant) }],
      },
      "iam:GetAccountAuthorizationDetails",
    );

  if (o.org !== undefined && o.org !== "unproven") {
    const join = new ScopeJoin("orgs");
    const feed = (op: string, body: JsonValue, items = 1, request: RawPage["source"]["request"] = {}) => {
      for (const item of join.absorb({
        collector: "orgs",
        source: source(`organizations:${op}`, request),
        body,
        items,
        observed_at: NOW,
      })) {
        add(item.kind, item.raw, item.source.api, o.memberOrg ? OTHER_ACCOUNT : ACCOUNT);
      }
    };
    const rootId = "r-example";
    const types = o.disabledScp ? [] : [{ Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" }];
    feed("DescribeOrganization", {
      Organization: { Id: "o-fixture000", MasterAccountId: OTHER_ACCOUNT, FeatureSet: "ALL" },
    });
    if (o.memberOrg && !o.unreadAccountInventory)
      feed("ListAccounts", { Accounts: [{ Id: ACCOUNT, State: "ACTIVE" }] });
    if (o.org !== "missing") {
      if (!o.unreadRootInventory)
        feed("ListRoots", { Roots: [{ Id: rootId, PolicyTypes: o.org === "malformedRootTypes" ? [null] : types }] });
      const summaries = [
        "p-root",
        "p-account",
        ...(o.hierarchy ? o.hierarchy.slice(1, -1).map((_, i) => `p-ou${i}`) : o.org === "ou" ? ["p-ou"] : []),
      ].map((Id) => ({
        Id,
        Arn: `arn:aws:organizations::${OTHER_ACCOUNT}:policy/o-fixture000/service_control_policy/${Id}`,
        Type: "SERVICE_CONTROL_POLICY",
      }));
      feed(
        "ListPolicies",
        { Policies: summaries, ...(o.org === "truncatedRootDeny" ? { NextToken: "next" } : {}) },
        summaries.length,
        { Filter: "SERVICE_CONTROL_POLICY" },
      );
      if (o.org === "missingPoliciesPage") feed("ListPolicies", {}, 0, { Filter: "SERVICE_CONTROL_POLICY" });
      for (const summary of summaries) {
        const level = summary.Id.slice(2);
        const blocks = level === o.org || (level === "root" && o.org === "truncatedRootDeny");
        const at = level === "root" ? 0 : level === "account" ? -1 : Number(level.slice(2)) + 1;
        const state = o.hierarchy?.at(at);

        const content =
          state === "deny" || blocks
            ? doc(grant, deny("BoolIfExists"))
            : state === "allow-only"
              ? doc(scoped)
              : doc(grant, ...(state === "deny-admin" ? [denyAdminRead] : []));
        feed("DescribePolicy", {
          Policy: { PolicySummary: summary, Content: JSON.stringify(state === "unread" ? {} : content) },
        });
        feed("ListTargetsForPolicy", {
          PolicyId: summary.Id,
          Targets: [
            level === "root"
              ? { TargetId: rootId, Type: "ROOT" }
              : level === "account"
                ? { TargetId: ACCOUNT, Type: "ACCOUNT" }
                : { TargetId: `ou-example-${level}`, Type: "ORGANIZATIONAL_UNIT" },
          ],
        });
        if (o.org === "missingTargetsPage" && level === "root")
          feed("ListTargetsForPolicy", { PolicyId: summary.Id }, 0);
      }
    }
    for (const item of join.finish()) add(item.kind, item.raw, item.source.api, o.memberOrg ? OTHER_ACCOUNT : ACCOUNT);
  }
  if (o.attachmentUnread)
    for (const record of evidence.filter((r) => r.kind === "iam.user"))
      rejected.set(record.eid, [
        `material.AttachedManagedPolicies[0].${o.customerManaged ? "PolicyArn_h" : "PolicyArn"}`,
      ]);
  if (o.corrupt)
    for (const e of evidence.filter((e) => e.kind === "iam.user")) rejected.set(e.eid, ["material.UserPolicyList"]);
  const receipts = [
    ...(o.missing?.path === "source.account" || o.missing?.path === "source.region"
      ? [
          receipt("iam", { account: OTHER_ACCOUNT }),
          receipt("iam", { region: REGION }),
          receipt("orgs", { account: OTHER_ACCOUNT }),
          receipt("orgs", { region: REGION }),
        ]
      : []),
    ...healthyReceipts().filter((r) => r.collector !== "iam" && r.collector !== "orgs"),
    ...(o.iamReceipt &&
    (o.iamReceipt.collector !== "iam" || o.iamReceipt.account !== ACCOUNT || o.iamReceipt.region !== "global")
      ? [receipt("iam")]
      : []),
    o.iamReceipt ?? {
      ...receipt("iam", {
        ...(o.iamPartial || o.policyVersionRefused ? { status: "PARTIAL" } : {}),
        ...(o.policyVersionRefused ? { reason: "AccessDenied" } : {}),
        controls: [control("C3", "PASS", { account: ACCOUNT, region: "global" })],
      }),
      ...(o.policyVersionRefused
        ? { errors: [{ api: "iam:ListPolicyVersions", code: "AccessDenied", count: 1 }] }
        : {}),
    },
    o.org === undefined || o.org === "unproven"
      ? receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" })
      : receipt("orgs", {
          account: o.memberOrg ? OTHER_ACCOUNT : ACCOUNT,
          ...(o.otherParentRefused ? ({ status: "PARTIAL", reason: "AccessDenied" } as const) : {}),
        }),
  ];

  const input = RuleCtxInput.parse(baseInput({ evidence, receipts }));
  for (const record of input.evidence) {
    if (o.missing?.eid === record.eid) {
      switch (o.missing.path) {
        case "source.account":
          record.source.account = record.source.account === ACCOUNT ? OTHER_ACCOUNT : ACCOUNT;
          break;
        case "source.api":
          record.source.api = "iam:GetUser";
          break;
        case "source.region":
          record.source.region = REGION;
          break;
        case "resource.stable_id_h":
          record.resource.stable_id_h = keyed("different-owner");
          break;
        case "collector_run_id":
          record.collector_run_id = "01J9Q6M7A2B3C4DEFGHJKMNPQR";
          break;
        case "observed_at":
          record.observed_at = USER_CREATED;
          break;
        default:
          dropField(record, o.missing.path);
      }
      rejected.set(record.eid, [...(rejected.get(record.eid) ?? []), o.missing.path]);
    }
    o.envelopes?.(envelopeDimensions(record));
    if (o.present?.eid === record.eid) {
      supplyField(record, o.present);
      if (o.present.path.startsWith("source") || o.present.path === "kind") {
        const collector = collectorForNeed(record.kind);
        if (collector) input.receipts.push(receipt(collector, record.source));
      }
    }
    if (o.fields) {
      registeredDimensions(record, o.fields);
      for (const dim of o.schema ?? []) if (dim.kind === record.kind) o.fields({ ...dim, eid: record.eid });
      traceFields(record, o.fields);
    }
  }
  const out = runDetection({
    ctx: input,
    rules: [V010],
    iamPosture: {
      arn: (hash) => (o.unreadArn ? undefined : registries.arns.arnOf(hash)),
      pattern: (entry) => registries.patterns.get(entry)?.raw,
      keyed,
      incomplete: (r, fields) => {
        for (const path of fields ?? []) o.fields?.({ kind: r.kind, eid: r.eid, path });
        return (rejected.get(r.eid) ?? []).some(
          (lost) =>
            fields === undefined ||
            fields.some(
              (field) =>
                field === lost ||
                lost.startsWith(`${field}.`) ||
                lost.startsWith(`${field}[`) ||
                field.startsWith(`${lost}.`) ||
                field.startsWith(`${lost}[`),
            ),
        );
      },
      orgPath: () =>
        o.hierarchy && !o.unresolvedPath
          ? {
              ...(o.parentChain === undefined || o.parentChain === "complete"
                ? { root: o.pathRoot ?? "r-example" }
                : {}),
              inventoryComplete: !o.unreadRootInventory,
              units: o.hierarchy
                .slice(1, -1)
                .map((_, i) => `ou-example-ou${i}`)
                .reverse()
                .slice(0, o.parentChain === "failed" ? 0 : o.parentChain === "partial" ? 1 : undefined),
            }
          : undefined,
      ...(o.org === undefined ? { standalone: ACCOUNT } : {}),
    } satisfies Required<Omit<IamPostureEvidence, "standalone">> & Pick<IamPostureEvidence, "standalone">,
  });
  expect(out.feedback.errors).toEqual([]);
  expect(out.feedback.rejected, JSON.stringify(o.present ?? o.missing)).toEqual([]);
  const finding = out.findings.find((f) => f.facts.code === ADMIN_KEY_MFA);
  const coverage = Coverage.parse({
    accounts: [ACCOUNT],
    regions_by_account: { [ACCOUNT]: [REGION] },
    clusters: [],
    receipts,
    controls: { pass: 1, na: 0, fail: 0 },
    org_mode: "none",
  });
  const row =
    finding === undefined
      ? undefined
      : DashboardFinding.parse(
          dashboardFinding(finding, {
            handles,
            accounts: [{ id: ACCOUNT }],
            verdicts: null,
            suppressions: [],
            coverage,
          }),
        );
  const board = { ...EMPTY_BOARD, findings: row === undefined ? [] : [row] };
  return {
    finding,
    findings: out.findings,
    coverage,
    row,
    get detail() {
      return row === undefined
        ? ""
        : renderFinding({ board, finding: row, role: "viewer", intent: null, runs: [], now: new Date(NOW) }).body;
    },
    get list() {
      return renderFindings(board, new URLSearchParams("view=all")).body;
    },
  };
}

describe("administrative key posture through Watch and the operator view", () => {
  it.each([
    ["iam:GetAccountSummary", "high"],
    ["iam:CreateUser", "high"],
    ["iam:EnableMFADevice", "info"],
    ["iam:CreateVirtualMFADevice", "info"],
  ])("keeps inherited escalation high alongside key posture when the group denies %s", (Action, posture) => {
    const { finding, findings } = assess({
      group: true,
      groupAttachments: [true],
      managedRead: "allow",
      attachments: [],
      recentConsole: true,
      statements: [{ Effect: "Deny", Action, Resource: "*" }],
    });
    expect(finding?.severity.assigned).toBe(posture);
    expect(findings.find((f) => f.facts.code === "PRIVESC")).toMatchObject({
      facts: { shape: "human", last_use: "recent", group_grants: 1, active_keys: 1 },
      severity: { assigned: "high" },
    });
  });

  it("distinguishes a refused policy-version read from a refused identity inventory", () => {
    const pair = receiptVariants(receiptPaths).find((d) => d.path === "errors[0].api");
    if (!pair) throw new Error("missing receipt API dimension");
    for (const [iamReceipt, gap] of [
      [pair.before, "boundary_document"],
      [pair.after, "identity_receipt"],
    ] as const)
      expect(assess({ iamReceipt, boundary: "missing" }).finding?.facts.posture_gap).toBe(gap);
  });

  it("intersects applicable SCP levels for each root to account path", () => {
    const states = ["deny", "allow", "allow-only", "unread"] as const;
    for (const length of [2, 3, 4])
      for (let i = 0; i < states.length ** length; i++) {
        const hierarchy = Array.from({ length }, (_, j) => states[Math.floor(i / 4 ** j) % 4] ?? states[0]);
        for (const unreadRootInventory of [false, true])
          for (const parentChain of ["complete", "partial", "failed"] as const) {
            const units = hierarchy.slice(1, -1);
            const complete =
              !unreadRootInventory &&
              !hierarchy.includes("unread") &&
              (units.length === 0 || parentChain === "complete");
            const visibleDeny = complete && hierarchy.includes("deny");
            const excluded = complete && hierarchy.includes("allow-only");
            const verdict = complete ? (visibleDeny || excluded ? "restricted" : "allowed") : "unknown";
            const result = assess({
              org: "allow",
              hierarchy,
              boundary: "allow",
              otherParentRefused: true,
              unreadRootInventory,
              parentChain,
            });
            const facts = result.finding?.facts;
            const label = `${hierarchy.join("/")} (roots ${unreadRootInventory ? "unread" : "read"}, parents ${parentChain})`;
            expect(facts?.mfa_absent, label).toBe(verdict);
            expect(facts?.key_posture, label).toBe(verdict);
            expect(facts?.posture_explicit_deny === true, label).toBe(visibleDeny);
            expect(result.row?.severity, label).toBe(verdict === "restricted" ? "info" : "high");
          }
      }
    expect(
      assess({
        org: "allow",
        hierarchy: ["deny", "allow"],
        memberOrg: true,
        unreadRootInventory: true,
        unreadAccountInventory: true,
        boundary: "allow",
      }).finding?.facts,
    ).toMatchObject({ key_posture: "unknown", posture_scp_unread: true });
    const unknownPath = assess({
      org: "allow",
      hierarchy: ["deny", "allow", "allow"],
      unresolvedPath: true,
      boundary: "allow",
    });
    expect(unknownPath.row?.severity).toBe("high");
    expect(unknownPath.finding?.facts).toMatchObject({ key_posture: "unknown", posture_gap: "scp_ancestry" });
    expect(assess({ org: "truncatedRootDeny", boundary: "allow" }).finding?.facts).toMatchObject({
      key_posture: "unknown",
      posture_gap: "scp_inventory",
    });
    // Under load this took 12 s. It enumerates all restriction states for each supported hierarchy depth.
  }, 40_000);

  it("retains the union of errors across receipt field combinations", () => {
    const variants = receiptVariants(receiptPaths);
    expect(variants).toHaveLength(43);
    const first = variants[0];
    if (!first) throw new Error("missing receipt variants");
    const subsets = variants.flatMap((a, i) => variants.slice(i + 1).map((b) => [a, b]));
    subsets.push(...variants.map((variant) => [variant]), variants);
    for (let seed = 1; seed <= 43; seed++) subsets.push(variants.filter((_, i) => (i * seed + seed) % 47 < 15));
    const apis = iamCollectorApis();
    const errors = new Map([...apis].map((api) => [api, { api, code: "AccessDenied", count: 1 }]));
    const exercised = new Set<string>();
    for (const group of subsets) {
      const receipts = group.map(({ after }) => after);
      const expected = new Set(receipts.flatMap((r) => r.errors.map((e) => e.api)));
      const mixed = { ...first.before, errors: receipts.flatMap((r) => r.errors) };
      const combined = combinedReceipt(
        group.map((v) => v.path),
        mixed.errors,
      );
      expect(unreadIamInputs([combined])).toEqual(expected);
      for (const api of apis) {
        const error = errors.get(api);
        if (!error) throw new Error(`missing error fixture for ${api}`);
        expect(unreadIamInputs([{ ...combined, errors: [error, ...combined.errors] }]), api).toEqual(
          new Set([api, ...expected]),
        );
        exercised.add(api);
      }
      const scoped = combined.account === ACCOUNT && combined.region === "global" && combined.collector === "iam";
      const observed = assess({ iamReceipt: combined, boundary: "missing" }).finding?.facts;
      expect(observed?.posture_versions_unread === true).toBe(scoped && expected.has("iam:ListPolicyVersions"));
      if (scoped && expected.has("iam:GetAccountAuthorizationDetails"))
        expect(observed?.posture_identity_unread).toBe(true);
      expect(unreadIamInputs(receipts)).toEqual(expected);
      expect(unreadIamInputs([mixed])).toEqual(expected);
      const facts = assess({ iamReceipt: mixed, boundary: "missing" }).finding?.facts;
      expect(facts?.posture_versions_unread === true).toBe(expected.has("iam:ListPolicyVersions"));
      expect(facts?.posture_identity_unread === true).toBe(
        [...expected].some((api) => api !== "iam:ListPolicyVersions"),
      );
    }
    expect(exercised).toEqual(apis);
    for (const error of errors.values()) {
      const facts = assess({ iamReceipt: { ...first.before, errors: [error] }, boundary: "missing" }).finding?.facts;
      const versionsOnly = error.api === "iam:ListPolicyVersions";
      expect(facts?.posture_versions_unread === true, error.api).toBe(versionsOnly);
      expect(facts?.posture_identity_unread === true, error.api).toBe(!versionsOnly);
    }
  });

  it("limits the catalog claim to keys with observed or unresolved admin grants", () => {
    const claim = catalogEntry(loadCatalog(), "V-010")?.what;
    expect(claim).toContain(
      "active key MFA limits for observed or unresolved admin grants, excluding known non-admins",
    );
    const limited = { statements: [scoped], boundary: "restrictive" } as const;
    expect(assess(limited).finding).toBeUndefined();
    expect(assess({ boundary: "restrictive" }).row?.severity).toBe("info");
    expect(assess({ ...limited, unreadAttachment: true }).row?.state).toBe("UNOBSERVED");
  });

  it.each([
    {
      name: "self-scoped inherited grants",
      options: { statements: [mfaAdmin, ...self], group: true },
      state: "allowed",
      mfa: ["allowed", "allowed", "allowed"],
    },
    { name: "broad resource grant", options: {}, state: "allowed", mfa: ["allowed", "allowed", "allowed"] },
    {
      name: "broad grant excluding a separate service",
      options: { statements: [{ Effect: "Allow", NotAction: ["billing:*"], Resource: "*" }] },
      state: "allowed",
      mfa: ["allowed", "allowed", "allowed"],
    },
    {
      name: "Bool false deny",
      options: { statements: [grant, deny("Bool")] },
      state: "allowed",
      mfa: ["allowed", "restricted", "allowed"],
    },
    {
      name: "BoolIfExists false deny",
      options: { statements: [grant, deny("BoolIfExists")] },
      state: "restricted",
      mfa: ["restricted", "restricted", "allowed"],
      layer: "identity",
    },
    {
      name: "a permissions boundary",
      options: { boundary: "restrictive" },
      state: "restricted",
      mfa: ["restricted", "restricted", "allowed"],
      layer: "boundary",
    },
    {
      name: "a root SCP",
      options: { org: "root" },
      state: "restricted",
      mfa: ["restricted", "restricted", "allowed"],
      layer: "scp",
    },
    {
      name: "an account SCP",
      options: { org: "account" },
      state: "restricted",
      mfa: ["restricted", "restricted", "allowed"],
      layer: "scp",
    },
  ] as const)("$name preserves all three MFA context results", ({ options, state, mfa, ...expected }) => {
    const r = assess(options);
    expect(r.finding?.facts).toMatchObject({
      key_posture: state,
      observed_active_keys: 1,
      mfa_enrolled: false,
      mfa_absent: mfa[0],
      mfa_false: mfa[1],
      mfa_true: mfa[2],
    });
    if ("layer" in expected) expect(r.finding?.facts.posture_layer).toBe(expected.layer);
    expect(r.row).toMatchObject({ severity: state === "allowed" ? "high" : "info", runbook: "R-08" });
    expect(r.detail).toContain(`Long-term key with the MFA key absent is ${mfa[0]}`);
    expect(r.detail).toContain(`MFA explicitly false in the policy-only comparison is ${mfa[1]}`);
    expect(r.detail).toContain(`MFA explicitly true in the policy comparison is ${mfa[2]}`);
    expect(r.detail).toContain("IAM-wide scope with MFA is allowed");
    expect(r.detail).toContain('href="/runbooks/R-08"');
    expect(r.list).toContain("IAM administrative access key and MFA policy assessment");
  });

  it.each([
    [{ boundary: "missing" }, "boundary_document", "permissions boundary"],
    [{ boundary: "missing", policyVersionRefused: true }, "boundary_document", "permissions boundary"],
    [{ org: "missing" }, "scp_inventory", "SCP status, documents or attachments"],
    [{ org: "malformedRootTypes" }, "scp_inventory", "SCP status, documents or attachments"],
    [{ org: "missingPoliciesPage" }, "scp_inventory", "SCP status, documents or attachments"],
    [{ org: "missingTargetsPage" }, "scp_inventory", "SCP status, documents or attachments"],
    [{ org: "ou" }, "scp_ancestry", "applicable OU ancestry"],
    [{ org: "unproven" }, "org_membership", "organization membership"],
  ] as const)("keeps the high grade through an unread restriction layer %#", (options, gap, phrase) => {
    const r = assess(options);
    expect(r.row?.severity).toBe(assess().row?.severity);
    expect(r.row?.severity).toBe("high");
    expect(r.row?.state).not.toBe("UNOBSERVED");
    expect(r.finding?.facts).toMatchObject({ key_posture: "unknown", posture_gap: gap });
    expect(r.finding?.facts).not.toHaveProperty("posture_explicit_deny");
    expect(r.detail).toContain("conclusion is unknown");
    expect(r.detail).toContain(phrase);
  });

  it("names each unread restriction layer and lowers the grade only with a proven restriction", () => {
    const unread = assess({ boundary: "missing", org: "missingTargetsPage" });
    expect(unread.row?.severity).toBe("high");
    expect(unread.detail).toContain("The permissions boundary could not be fully assessed.");
    expect(unread.detail).toContain("The applicable SCPs could not be fully assessed.");
    const read = assess({ boundary: "missing", org: "root" });
    expect(read.row?.severity).toBe("high");
    expect(read.finding?.facts).toMatchObject({ key_posture: "unknown", posture_gap: "boundary_document" });
  });

  it.each([
    [{ absentReport: true }, "credential_report", "credential report"],
    [{ absentKeyInventory: true }, "key_inventory", "could not be reconciled"],
    [{ absentReport: true, active: false }, "credential_report", "credential report"],
    [{ iamPartial: true }, "identity_receipt", "IAM collection"],
    [{ corrupt: true }, "policy_documents", "identity policy"],
    [{ managedUnread: true }, "policy_documents", "identity policy"],
    [{ staleDefault: true }, "policy_documents", "default version"],
    [{ groupList: {} }, "group_inventory", "group membership"],
    [{ statements: [grant, { ...deny("Bool"), Condition: { Bool: {} } }] }, "policy_documents", "identity policy"],
    [{ generated: KEY_CREATED }, "report_freshness", "older than four hours"],
    [{ reportCreated: KEY_CREATED }, "credential_generation", "same credential inventory"],
    [{ reportKeyDate: USER_CREATED }, "credential_generation", "same credential inventory"],
    [
      { statements: [grant, { ...deny("Bool"), Condition: { IpAddress: { "aws:SourceIp": "192.0.2.0/24" } } }] },
      "request_context",
      "policy condition",
    ],
  ] as const)("holds an incomplete assessment with its specific reason %#", (options, gap, phrase) => {
    const r = assess(options);
    const undecided =
      ["absentKeyInventory", "corrupt", "managedUnread", "staleDefault"].some((k) => k in options) ||
      ("active" in options && !options.active) ||
      ("statements" in options && gap === "policy_documents");
    expect(r.finding?.state === "UNOBSERVED").toBe(undecided);
    expect(r.finding?.facts).toMatchObject({ key_posture: "unknown", posture_gap: gap });
    expect(r.detail).toContain("conclusion is unknown");
    expect(r.detail).toContain(phrase);
    expect(r.detail).not.toContain("collected policies allow the tested MFA actions");
  });

  it("does not treat a sampled administrative read as IAM-wide authorization", () => {
    const r = assess({ boundary: "narrow" });
    expect(r.finding).toMatchObject({
      facts: { mfa_absent: "allowed", mfa_admin_read: "allowed", mfa_iam_wide: "unknown", posture_gap: "admin_scope" },
    });
    expect(r.row?.severity).toBe("high");
    expect(r.detail).toContain("did not establish unrestricted IAM scope");
  });

  it.each<[string, Options]>([
    ["identity policy", { statements: [grant, denyAdminRead] }],
    ["permissions boundary", { boundary: "deny-admin" }],
    ["root SCP", { org: "allow", hierarchy: ["deny-admin", "allow"] }],
    ["OU SCP", { org: "allow", hierarchy: ["allow", "deny-admin", "allow"] }],
    ["account SCP", { org: "allow", hierarchy: ["allow", "deny-admin"] }],
  ])("keeps a sampled admin-read denial high in the %s", (_layer, options) => {
    const result = assess(options);
    expect(result.row?.severity).toBe("high");
    expect(result.finding?.facts).toMatchObject({
      key_posture: "unknown",
      posture_gap: "admin_scope",
      mfa_absent: "allowed",
      mfa_admin_read: "restricted",
      mfa_iam_wide: "unknown",
    });
    expect(result.finding?.facts).not.toHaveProperty("posture_layer");
  });

  it.each([USER, `\${aws:username}`])("holds a deny limited to the virtual MFA device named %s", (name) => {
    const result = assess({
      statements: [
        grant,
        { Effect: "Deny", Action: "iam:CreateVirtualMFADevice", Resource: `arn:aws:iam::${ACCOUNT}:mfa/${name}` },
      ],
    });
    expect(result.row?.severity).toBe("high");
    expect(result.finding?.facts).toMatchObject({
      key_posture: "unknown",
      mfa_absent: "unknown",
      mfa_absent_gap: "request_context",
    });
    expect(result.finding?.facts).not.toHaveProperty("posture_layer");
  });

  it.each([
    { Resource: `arn:aws:iam::${ACCOUNT}:role/*` },
    { Resource: `arn:aws:iam::${ACCOUNT}:user/\${aws:username}` },
    { NotResource: `arn:aws:iam::${ACCOUNT}:role/*` },
    { NotResource: `arn:aws:iam::${ACCOUNT}:role/app` },
    { NotResource: [`arn:aws:iam::${ACCOUNT}:role/app-*`, `arn:aws:iam::${ACCOUNT}:user/\${aws:username}`] },
    { Resource: "arn:aws:s3:::site/*" },
    { NotResource: ["arn:aws:s3:::*", "arn:aws:s3:::site"] },
  ])("reads a statement whose resources the record says more of as any other: %j", (on) => {
    const { finding } = assess({ statements: [grant, { Effect: "Allow", Action: "iam:TagRole", ...on }] });
    expect(finding?.facts).toEqual(assess({ statements: [grant] }).finding?.facts);
  });

  it.each([
    [`arn:aws:iam::${ACCOUNT}`, `arn:aws:iam::${ACCOUNT}:*`, "high"],
    ["arn:aws:iam::*", "arn:aws:iam::*:*", "high"],
    ["arn:aws:iam:", "arn:aws:iam::*:*", "high"],
    ["arn:aws:iam", "arn:aws:iam:*:*:*", "high"],
    // An account that is there and empty is no account's.
    ["arn:aws:iam::", "arn:aws:iam:::*", "info"],
    [`arn:aws:iam::${OTHER_ACCOUNT}`, `arn:aws:iam::${OTHER_ACCOUNT}:*`, "info"],
  ])("reads %s in a NotResource as %s", (short, whole, severity) => {
    const but = (NotResource: string) =>
      assess({ statements: [grant, { Effect: "Deny", Action: "iam:EnableMFADevice", NotResource }] });
    const [one, other] = [but(short), but(whole)];
    expect(one.finding?.facts).toEqual(other.finding?.facts);
    for (const { row, finding } of [one, other]) {
      expect(row?.severity).toBe(severity);
      expect(finding?.facts).toMatchObject(
        severity === "high"
          ? { key_posture: "unknown", mfa_absent: "allowed" }
          : { key_posture: "restricted", mfa_absent: "restricted" },
      );
    }
  });

  it("proves a creation restriction when a deny covers the whole virtual MFA device namespace", () => {
    const result = assess({
      statements: [
        grant,
        ...[USER, "*"].map((name) => ({
          Effect: "Deny",
          Action: "iam:CreateVirtualMFADevice",
          Resource: `arn:aws:iam::${ACCOUNT}:mfa/${name}`,
        })),
      ],
    });
    expect(result.row?.severity).toBe("info");
    expect(result.finding?.facts).toMatchObject({
      key_posture: "restricted",
      mfa_absent: "restricted",
      posture_explicit_deny: true,
    });
  });

  it("keeps fully read SCPs out of the unread text when another layer proves a restriction", () => {
    const result = assess({
      boundary: "restrictive",
      org: "allow",
      hierarchy: ["deny-admin", "allow"],
    });
    expect(result.row?.severity).toBe("info");
    expect(result.finding?.facts).toMatchObject({
      key_posture: "restricted",
      posture_layer: "boundary",
      mfa_iam_wide: "unknown",
      mfa_iam_wide_gap: "admin_scope",
    });
    expect(result.finding?.facts).not.toHaveProperty("posture_scp_unread");
    expect(result.detail).toContain("The assessed combination is restricted");
    expect(result.detail).not.toContain("The applicable SCPs could not be fully assessed");
  });

  it.each(["2008-10-17", "omitted"] as const)("does not expand a resource variable at policy version %s", (version) => {
    const r = assess({ version, statements: [mfaAdmin, ...self] });
    expect(r.finding?.facts).toMatchObject({
      key_posture: "restricted",
      mfa_absent: "restricted",
      mfa_true: "allowed",
    });
    expect(r.detail).toContain("root-path virtual MFA ARN named exactly after this user");
  });

  it("holds all contexts when an attachment is unread even alongside a visible deny", () => {
    const r = assess({ statements: [grant, deny("BoolIfExists")], unreadAttachment: true });
    expect(r.finding?.facts).toMatchObject({
      key_posture: "unknown",
      posture_gap: "policy_documents",
      mfa_absent: "unknown",
      mfa_true: "unknown",
      mfa_true_gap: "policy_documents",
    });
  });

  it("holds what would otherwise be an implicit deny when another attachment is unread", () => {
    const r = assess({ statements: [mfaAdmin], unreadAttachment: true });
    expect(r.finding?.facts).toMatchObject({ key_posture: "unknown", mfa_absent: "unknown" });
  });

  it("requires the attached policy version from the user's collecting account", () => {
    const local = assess({ managedRead: "local" });
    expect(local.finding?.facts).toMatchObject({ key_posture: "restricted", posture_explicit_deny: true });
    const other = assess({ managedRead: "other" });
    expect(other.finding?.facts).toMatchObject({ key_posture: "unknown", posture_gap: "policy_documents" });
  });

  it("accepts an expired sibling and holds the inventory when a sibling's status is unknown", () => {
    const expired = assess({ secondKeyStatus: "Expired" });
    expect(expired.finding?.facts).toMatchObject({ key_posture: "allowed", observed_active_keys: 1 });
    const unread = assess({ secondKeyStatus: "Unsupported" });
    expect(unread.finding?.facts).toMatchObject({
      key_posture: "unknown",
      posture_gap: "key_inventory",
      observed_active_keys: 1,
    });
  });

  it("never lowers the grade of an observed key when a grading input becomes unknown", () => {
    const complete: Options = { secondKeyStatus: "Inactive", boundary: "allow", org: "allow", managedRead: "allow" };
    const observed = assess(complete);
    expect(observed.finding?.facts.key_posture).toBe("allowed");
    const baseline = observed.row?.severity;
    expect(baseline).toBe("high");
    const unknowns: Record<string, Options> = {
      receipt: { iamPartial: true },
      boundary: { boundary: "missing" },
      organization: { org: "unproven" },
      scpDocument: { org: "missing" },
      scpAncestry: { org: "ou" },
      requestContext: { unreadArn: true },
      reportFreshness: { generated: KEY_CREATED },
      userGeneration: { reportCreated: KEY_CREATED },
      keyGeneration: { reportKeyDate: USER_CREATED },
    };
    for (const [input, missing] of Object.entries(unknowns)) {
      const r = assess({ ...complete, ...missing });
      expect(r.finding?.facts.key_posture, input).toBe("unknown");
      expect(r.row?.severity, input).toBe(baseline);
    }
  });

  it("checks the output branches for every posture observation in the corpus", () => {
    const corpus = outputCorpus();
    const inputs: Options[] = [
      {},
      { active: false },
      { absentKeyInventory: true },
      { absentReport: true },
      { group: true },
      { groupList: {} },
      { org: "allow", hierarchy: ["allow", "deny", "allow"] },
      { org: "allow", hierarchy: ["allow", "allow-only", "allow"] },
      { org: "allow", hierarchy: ["allow", "deny", "allow"], pathRoot: "r-other" },
      { org: "allow", hierarchy: ["deny", "unread", "allow"] },
      { org: "allow", hierarchy: ["allow", "unread", "allow"] },
      {
        org: "allow",
        hierarchy: ["deny", "allow"],
        memberOrg: true,
        unreadRootInventory: true,
        unreadAccountInventory: true,
      },
      { org: "allow", hierarchy: ["deny", "allow"], unreadRootInventory: true, parentChain: "failed" },
      { corrupt: true },
      { managedUnread: true },
      { staleDefault: true },
      { iamPartial: true },
      { policyVersionRefused: true },
      { reportCreated: KEY_CREATED },
      { generated: KEY_CREATED },
      { reportKeyDate: USER_CREATED },
      { unreadArn: true },
      ...(["allow", "missing", "narrow", "restrictive"] as const).map((boundary) => ({ boundary })),
      ...(
        [
          "allow",
          "missing",
          "root",
          "ou",
          "account",
          "unproven",
          "truncatedRootDeny",
          "missingPoliciesPage",
          "missingTargetsPage",
          "malformedRootTypes",
        ] as const
      ).map((org) => ({ org })),
      ...(["allow", "local", "other"] as const).map((managedRead) => ({ managedRead })),
      { statements: [scoped] },
      { statements: [mfaAdmin, ...self] },
      { version: "omitted", statements: [mfaAdmin, ...self] },
      ...["Bool", "BoolIfExists", "Null", "Unknown"].map((op) => ({ statements: [grant, deny(op)] })),
      { statements: [{ Effect: "Allow", NotAction: ["billing:*"], Resource: "*" }] },
      { statements: [grant, { Effect: "Deny", Action: "iam:*", Resource: "*" }] },
      { statements: [grant, { Effect: "Deny", NotAction: ["s3:*"], NotResource: ["*"] }] },
      { boundary: "missing", org: "root" },
      { boundary: "restrictive", org: "missing" },
      { attachments: [false, true], managedRead: "allow" },
      { group: true, groupAttachments: [false, true], managedRead: "allow" },
      ...statuses.flatMap((firstStatus) => statuses.map((secondKeyStatus) => ({ firstStatus, secondKeyStatus }))),
      ...uses.flatMap((slot1) =>
        uses.map((slot2) => ({ slot1, slot2, keyUse: slot2, siblingUse: slot1, secondKeyStatus: "Active" })),
      ),
    ];
    for (const marked of [true, false, undefined])
      for (const other of [true, false, undefined])
        for (const defaultId of ["v1", "v2", "v3"])
          inputs.push({
            statements: [scoped],
            managedRead: "allow",
            customerManaged: true,
            versions: [
              { id: "v1", marked, admin: true },
              { id: "v2", marked: other },
            ],
            defaultId,
          });
    inputs.push(
      { attachmentUnread: true, statements: [scoped], managedRead: "allow" },
      { attachmentUnread: true, customerManaged: true, statements: [scoped], managedRead: "allow" },
      { group: true, groupList: ["missing-group"] },
      { org: "allow", memberOrg: true },
      { org: "allow", disabledScp: true },
      { mfa: true },
      { statements: [scoped], managedRead: "allow", customerManaged: true },
    );
    const schema = fixtureFields.filter((d) => d.kind !== "receipt");
    const varied = new Set<string>();
    for (const { path, before, after } of receiptVariants(receiptPaths)) {
      const values = [before, after].map((iamReceipt) => {
        const result = assess({ iamReceipt, boundary: "missing" });
        const actual = result.coverage.receipts.find(
          (r) =>
            r.collector === iamReceipt.collector &&
            r.account === iamReceipt.account &&
            r.region === iamReceipt.region &&
            r.cluster === iamReceipt.cluster,
        );
        if (!actual) throw new Error(path);
        const value = receiptValue(actual, path.replaceAll("[0]", ".0"));
        corpus.row(() => assess({ iamReceipt, boundary: "missing" }).finding?.facts ?? null);
        return value;
      });
      if (JSON.stringify(values[0]) !== JSON.stringify(values[1])) varied.add(path);
    }
    expect([...varied].sort()).toEqual([...receiptPaths].sort());
    const observedFields = new Set<string>();
    const envelopes = new Set<string>();
    for (const options of inputs) {
      const dimensions: ReadDimension[] = [];
      assess({
        ...options,
        schema,
        envelopes: (fields) => {
          for (const present of fields) {
            const key = `${present.kind}/${present.path}`;
            if (envelopes.has(key)) continue;
            envelopes.add(key);
            if (
              [
                "collector_run_id",
                "observed_at",
                "resource.stable_id_h",
                "source.account",
                "source.api",
                "source.region",
              ].includes(present.path)
            )
              dimensions.push({ eid: present.eid, kind: present.kind, path: present.path });
            corpus.row(() => {
              const { finding, row } = assess({ ...options, present });
              return [key, row?.severity, row?.state, finding && keyPostureWords(finding.facts)];
            });
          }
        },
        fields: (read) => {
          const key = `${read.kind}/${read.path}`;
          if (!observedFields.has(key)) {
            observedFields.add(key);
            dimensions.push(read);
          }
        },
      });
      for (const present of dimensions.filter((d) => d.sample !== undefined))
        corpus.row(() => {
          const { finding, row } = assess({ ...options, present });
          return [present.kind, present.path, row?.severity, row?.state, finding && keyPostureWords(finding.facts)];
        });
      for (const missing of [undefined, ...dimensions])
        corpus.row(() => {
          const { finding, row, coverage } = assess({ ...options, missing });
          return [
            missing?.kind,
            missing?.path,
            row?.severity,
            row?.state,
            finding?.evidence,
            countOpenFindings(row ? [row] : [], (r) => r.severity),
            finding && keyPostureWords(finding.facts),
            finding && whatSegments(finding),
            finding && unobservedCause(finding, coverage),
          ];
        });
    }
    expect(schema.filter((d) => !observedFields.has(`${d.kind}/${d.path}`))).toEqual([]);
    const byKind = new Map<string, string[]>();
    for (const field of [...observedFields, ...envelopes, ...[...varied].map((path) => `receipt/${path}`)].sort()) {
      const [kind, path] = field.split("/");
      if (!kind || !path) throw new Error(field);
      const paths = byKind.get(kind) ?? [];
      paths.push(path);
      byKind.set(kind, paths);
    }
    expect([...byKind].map(([kind, paths]) => `${kind}: ${paths.join(", ")}`).join("\n")).toMatchSnapshot();
    expect({
      inputs: inputs.length,
      fields: observedFields.size + envelopes.size + varied.size,
      output: corpus.finish(),
    }).toMatchInlineSnapshot(`
      {
        "fields": 626,
        "inputs": 112,
        "output": "UilBIGoqEGYLa1y-u3IFLTkwTDux9uCeOVKMEbfJVoY",
      }
    `);
  }, 180_000);

  it("retains independent grant and key witnesses when each field read by the evaluators becomes unread", () => {
    const options: Options = {
      firstStatus: "Active",
      secondKeyStatus: "Active",
      groupList: ["example-operators"],
      managedRead: "allow",
      boundary: "allow",
      org: "allow",
      groupAttachments: [true],
      keyUse: "used",
      siblingUse: "never",
      slot1: "never",
      slot2: "used",
    };
    const reads = new Map<string, ReadDimension>();
    const seed = {
      key: "active",
      grants: 7,
      keyStatus: true,
      inline: true,
      managed: true,
      membership: true,
      groupPolicy: true,
      report: true,
      lastUsed: false,
      sibling: true,
    } as const;
    const baseline = assess({ ...options, fields: (read) => reads.set(JSON.stringify(read), read) }, seed);
    expect(baseline.row?.severity).toBe("high");
    for (const missing of reads.values()) {
      const observed = assess({ ...options, missing }, seed);
      // One field on one record cannot erase both keys or all three independent grants.
      expect([observed.row?.severity, observed.row?.state === "UNOBSERVED"], JSON.stringify(missing)).toEqual([
        "high",
        false,
      ]);
    }
  });

  describe("ordered attachments and effective key restrictions", () => {
    const lists = Array.from({ length: 15 }, (_, n) =>
      (n + 1)
        .toString(2)
        .slice(1)
        .split("")
        .map((bit) => bit === "1"),
    );
    const layers = [undefined, "allow", "missing", "restrictive", "narrow"] as const;
    const orgs = [
      undefined,
      "allow",
      "missing",
      "root",
      "account",
      "ou",
      "unproven",
      "truncatedRootDeny",
      "missingTargetsPage",
      "malformedRootTypes",
      "missingPoliciesPage",
    ] as const;
    const base = {
      key: "active",
      grants: managedGrant,
      keyStatus: true,
      inline: true,
      managed: true,
      membership: true,
      groupPolicy: true,
      report: true,
      lastUsed: false,
      sibling: true,
    } as const;
    const axes = {
      user: lists,
      group: lists,
      first: statuses,
      second: statuses,
      identityDeny: [true, false],
      boundary: layers,
      org: orgs,
      slot1: uses,
      slot2: uses,
      keyUse: uses,
      siblingUse: uses,
      report: [true, false],
      inline: [true, false],
      member: [true, false],
      managedAdmin: [true, false],
      groupAdmin: [true, false],
      reported: [undefined, [true, true], [true, false], [false, true], [false, false]] as const,
    };
    type Inputs = { [K in keyof typeof axes]: (typeof axes)[K][number] };
    const check = (inputs: Inputs) => {
      const { user, group, first, second, boundary, org, slot1, slot2, keyUse, siblingUse, report, inline, member } =
        inputs;
      const slots = [slot1, slot2],
        api = [keyUse, siblingUse];
      const { row, finding } = assess(
        {
          identityDeny: inputs.identityDeny,
          attachments: user,
          groupAttachments: group,
          reported: inputs.reported,
          firstStatus: first,
          secondKeyStatus: second,
          boundary,
          org,
          slot1: slots[0],
          slot2: slots[1],
          keyUse: api[0],
          siblingUse: api[1],
        },
        {
          ...base,
          grants:
            (inputs.managedAdmin ? managedGrant : 0) |
            (inline ? inlineGrant : 0) |
            (inputs.groupAdmin ? groupGrant : 0),
          report,
          membership: member,
        },
      );
      const active = [first, second].filter((s) => s === "Active").length;
      const inactive = [first, second].filter((s) => s === "Inactive").length;
      const observedGrant =
        inline ||
        (inputs.groupAdmin && member) ||
        (inputs.managedAdmin && (user.includes(true) || (member && group.includes(true))));
      const possibleGrant = observedGrant || user.includes(false) || !member || group.includes(false);
      const present =
        possibleGrant &&
        (!!active || !report || inputs.reported?.some(Boolean) || [first, second].includes("Unsupported"));
      const open = present && observedGrant && active > 0;
      const inventoryComplete =
        member &&
        !user.includes(false) &&
        !group.includes(false) &&
        boundary !== "missing" &&
        (org === undefined || org === "allow" || org === "root" || org === "account");
      const restricted =
        inventoryComplete && (inputs.identityDeny || boundary === "restrictive" || org === "root" || org === "account");
      const high = open && !restricted;
      const counts = countOpenFindings(row ? [row] : [], (r) => r.severity);
      const label = JSON.stringify(inputs);
      expect([!!row, row?.severity, row?.state === "UNOBSERVED", counts.open, counts.by.high], label).toEqual([
        present,
        present ? (high ? "high" : "info") : undefined,
        present && !open,
        +open,
        +high,
      ]);
      if (!present) return;
      const detail = keyPostureWords(finding?.facts ?? {}).join(" ");
      const expected = slots.flatMap((state, i) =>
        report && state !== "unread"
          ? [`Credential report slot ${i + 1}: ${state === "used" ? "use" : "no use"} recorded.`]
          : [],
      );
      for (const state of ["used", "never"] as const) {
        const n = api.filter((v) => v === state).length;
        if (n)
          expected.push(
            `GetAccessKeyLastUsed: ${state === "used" ? "use" : "no use"} recorded for ${n} ${n === 1 ? "key" : "keys"}.`,
          );
      }
      if (!expected.length) expected.push("Key usage could not be read.");
      expect(
        detail.match(/(?:Credential report slot [12]:|GetAccessKeyLastUsed:|Key usage could not be read)[^.]*\./g),
        label,
      ).toEqual(expected);
      for (const [count, status] of [
        [active, "active"],
        [inactive, "inactive"],
      ] as const) {
        const matches = detail.match(new RegExp(`\\b\\d+ ${status} keys? observed`, "g")) ?? [];
        expect(matches, label).toEqual(count ? [`${count} ${status} ${count === 1 ? "key" : "keys"} observed`] : []);
      }
    };
    it("checks each pair of attachment and usage inputs", () => {
      check({
        identityDeny: false,
        user: [false, true],
        group: [],
        first: "Active",
        second: "Expired",
        boundary: undefined,
        org: undefined,
        slot1: "unread",
        slot2: "used",
        keyUse: "unread",
        siblingUse: "unread",
        report: true,
        inline: true,
        member: true,
        managedAdmin: false,
        groupAdmin: false,
        reported: undefined,
      });
      const pairs = [...inputPairs(axes)];
      const names = Object.keys(axes) as (keyof Inputs)[];
      for (const [i, left] of names.entries())
        for (const right of names.slice(i + 1)) {
          const covered = new Set(pairs.map((row) => JSON.stringify([row[left], row[right]])));
          expect(covered.size, `${left} × ${right}`).toBe(axes[left].length * axes[right].length);
        }
      for (const inputs of pairs) check(inputs);
    }, 120_000);
    // Cross the effective grant witnesses, including an entirely unread grant, with every restriction.
    const witnesses = [
      ...grantWitnesses(fixtureFields),
      { inline: false, managedAdmin: true, groupAdmin: false, user: [false], group: [] },
    ];
    it("grades the group-managed-only witness with an allowing boundary and restrictive account SCP", () => {
      const selected = witnesses.filter((w) => w.group.includes(true) && !w.user.length && !w.inline && !w.groupAdmin);
      expect(selected).toHaveLength(1);
      for (const witness of selected)
        check({
          ...witness,
          first: "Active",
          second: "Expired",
          boundary: "allow",
          org: "account",
          identityDeny: false,
          report: true,
          member: true,
          reported: undefined,
          slot1: "used",
          slot2: "never",
          keyUse: "unread",
          siblingUse: "unread",
        });
    });
    it.each(statuses.flatMap((first) => statuses.map((second) => ({ first, second }))))(
      "checks every restriction with key states $first and $second",
      ({ first, second }) => {
        for (const witness of witnesses)
          for (const boundary of layers)
            for (const org of orgs)
              for (const identityDeny of [true, false])
                for (const report of [true, false])
                  check({
                    ...witness,
                    identityDeny,
                    first,
                    second,
                    boundary,
                    org,
                    report,
                    member: true,
                    reported: undefined,
                    slot1: "used",
                    slot2: "never",
                    keyUse: "unread",
                    siblingUse: "unread",
                  });
      },
      120_000,
    );
  });

  it("follows the observed evidence throughout the administrative key truth table", () => {
    const outcomes = new Map<string, { present: number; high: number; openHigh: number; grant: boolean }>();
    const id = (key: string, grants: number, mask: number) => `${key}/${grants}/${mask}`;
    for (const key of ["active", "inactive"] as const) {
      for (const grants of [groupGrant, inlineGrant, managedGrant, 0, 3, 5, 6, 7]) {
        for (let mask = 2 ** readAxes.length - 1; mask >= 0; mask--) {
          const read = (axis: ReadAxis) => !!(mask & (1 << readAxes.indexOf(axis)));
          const inputs = {
            key,
            grants,
            keyStatus: read("keyStatus"),
            inline: read("inline"),
            managed: read("managed"),
            groupPolicy: read("groupPolicy"),
            membership: read("membership"),
            report: read("report"),
            lastUsed: read("lastUsed"),
            sibling: read("sibling"),
          };
          const { finding, row, detail } = assess({}, inputs);
          const grant = !!(
            (grants & inlineGrant && inputs.inline) ||
            (grants & managedGrant && inputs.managed) ||
            (grants & groupGrant && inputs.groupPolicy && inputs.membership)
          );
          const canExcludeGrant = inputs.inline && inputs.managed && inputs.membership && inputs.groupPolicy;
          const canExcludeActive = inputs.keyStatus && key === "inactive" && inputs.sibling && inputs.report;
          const present = !canExcludeActive && (grant || !canExcludeGrant);
          const active = inputs.keyStatus && key === "active";
          const open = active && grant;
          const counts = countOpenFindings(row ? [row] : [], (r) => r.severity);
          const label = JSON.stringify(inputs);
          expect([!!finding, row?.state === "UNOBSERVED", row?.severity, counts.open, counts.by.high], label).toEqual([
            present,
            present && !open,
            present ? (open ? "high" : "info") : undefined,
            +open,
            +open,
          ]);
          if (present) {
            expect(/(?:usage|whether this key was used) could not be read/i.test(detail), label).toBe(
              !inputs.report && !inputs.lastUsed,
            );
            for (const [phrase, expected] of [
              ["1 active key observed", active],
              ["1 inactive key observed", inputs.keyStatus && key === "inactive"],
              ["whether the user has an active key", !active],
              ["An administrative identity policy grant was observed", grant],
              ["Whether this user has an administrative grant could not be established", !grant],
              ["Credential report slot 1: use recorded", inputs.report && key !== "inactive"],
              ["Credential report slot 1: no use recorded", inputs.report && key === "inactive"],
              ["GetAccessKeyLastUsed: no use recorded for 1 key", inputs.lastUsed && key !== "inactive"],
              ["GetAccessKeyLastUsed: use recorded for 1 key", inputs.lastUsed && key === "inactive"],
            ] as const)
              expect(detail.includes(phrase), `${label} ${phrase}`).toBe(expected);
          }
          outcomes.set(id(key, grants, mask), {
            present: +!!row,
            high: +(row?.severity === "high"),
            openHigh: counts.by.high,
            grant,
          });
        }
      }
    }
    expect(outcomes.size).toBe(4096);
    let edges = 0;
    for (const [label, before] of outcomes) {
      const [key = "", source, bits] = label.split("/");
      const mask = Number(bits);
      for (const [bit, axis] of readAxes.entries()) {
        if (!(mask & (1 << bit))) continue;
        edges++;
        const next = id(key, Number(source), mask ^ (1 << bit));
        const after = outcomes.get(next);
        if (!after) throw new Error(next);
        expect(after.present, `${label} to ${next}`).toBeGreaterThanOrEqual(before.present);
        if (before.high && (axis === "keyStatus" || (before.grant && !after.grant))) continue;
        expect(after.high, next).toBeGreaterThanOrEqual(before.high);
        expect(after.openHigh, next).toBeGreaterThanOrEqual(before.openHigh);
      }
    }
    expect(edges).toBe(16_384);
  }, 120_000);

  it("leaves an inactive key out of the assessment", () => {
    expect(assess({ active: false }).finding).toBeUndefined();
  });
});
