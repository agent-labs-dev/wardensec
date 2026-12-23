// V-003 scenario builders: iam.user / iam.role / iam.policy records as normalise/kinds.ts emits them, identity and
// key events with the request fields the REQUEST_FIELDS allowlist keeps, and the fixture list gen-rule-fixtures
// writes to fixtures/rules/V-003. Nothing here names a real estate; every handle is per-run random in production
// and fixed here only so the JSON is reproducible.
import type { z } from "zod";
import type {
  ChangeRecord,
  CollectorReceipt,
  EventRecord,
  EventRequest,
  EvidenceRecord,
  JsonValue,
  KeyedHash,
} from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { FixtureKind, RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  control,
  type EventOpts,
  event,
  healthyReceipts,
  KEY_H2,
  NOW,
  PRINCIPAL_H,
  PRINCIPAL_H2,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";

// The serialised form of a fixture (RuleFixture.parse input): `expect.unobserved` defaults on load.
export type FixtureInput = z.input<typeof RuleFixture>;

export interface Scenario {
  evidence: EvidenceRecord[];
  events: EventRecord[];
  changes: ChangeRecord[];
  receipts?: CollectorReceipt[];
}

export const CALLER_H: KeyedHash = PRINCIPAL_H;
export const DEPLOYER_H: KeyedHash = PRINCIPAL_H2;
export const OUTSIDER_H: KeyedHash = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
export const BOB_ID_H: KeyedHash = "77777777777777777777777777777777";
export const CAROL_ID_H: KeyedHash = "88888888888888888888888888888888";
export const DAVE_ID_H: KeyedHash = "89898989898989898989898989898989";
export const ERIN_ID_H: KeyedHash = "8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a";
export const ROLE_ID_H: KeyedHash = "99999999999999999999999999999999";
export const OLD_ROLE_ID_H: KeyedHash = "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a";
export const POLICY_ID_H: KeyedHash = "abababababababababababababababab";
export const POLICY2_ID_H: KeyedHash = "acacacacacacacacacacacacacacacac";
export const READONLY_ID_H: KeyedHash = "adadadadadadadadadadadadadadadad";
export const MINTED_KEY_H: KeyedHash = KEY_H2;
export const GROUP_H: KeyedHash = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

// request.userName is handles.principal(name) (user-n); request.policyArn / groupName are handles.resource (res-n).
export const BOB = "user-31";
export const CAROL = "user-32";
export const ERIN = "user-33";
export const CALLER_HANDLE = "user-7";
export const DEPLOYER_HANDLE = "user-8";
export const OUTSIDER_HANDLE = "user-9";
export const POLICY_HANDLE = "res-4242";
export const POLICY2_HANDLE = "res-4343";
export const UNKNOWN_POLICY_HANDLE = "res-9999";
export const GROUP_HANDLE = "res-55";
export const ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";
export const READONLY_POLICY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess";

// Chain anchor inside the 25 h lookup window that ends 15 min before NOW.
export const T0 = "2026-09-08T03:12:00Z";
export const T1 = "2026-09-08T01:00:00Z";
export const T2 = "2026-09-08T02:30:00Z";

export function at(base: string, seconds: number): string {
  return new Date(Date.parse(base) + seconds * 1000).toISOString();
}

export function tidAt(n: number): string {
  return `t/${n.toString(16).padStart(8, "0")}-1234-4abc-8def-0123456789ab`;
}

const ADMIN_DOCUMENT: JsonValue = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: ["*"], Resource: ["*"] }],
};
const SCOPED_DOCUMENT: JsonValue = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: ["wild:1111111111111111111111111111111a"] }],
};

interface RecordOpts {
  account?: string;
  handle?: string;
  untrusted?: Record<string, string>;
}

function iamRecord(
  kind: "iam.user" | "iam.role" | "iam.policy",
  type: string,
  stableId: string,
  idH: KeyedHash,
  material: Record<string, JsonValue>,
  opts: RecordOpts,
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  return {
    eid: eidFor(kind, account, "global", stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { MaxItems: 1000 },
    },
    resource: { type, stable_id_h: idH, handle: opts.handle ?? `res-${stableId.length + 60}` },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: opts.untrusted ?? { "material.UserName": "STR#0001", "material.Path": "STR#0002" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface UserRecordOpts extends RecordOpts {
  createDate: string;
  // AWS-owned ARNs stay literal in material; customer ones arrive as PolicyArn_h.
  attached?: string[];
  attachedH?: KeyedHash[];
  inlineAdmin?: boolean;
  inlineScoped?: boolean;
  groupsH?: KeyedHash[];
}

export function userRecord(stableId: string, idH: KeyedHash, o: UserRecordOpts): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Arn_h: sha256Hex(`arn|${stableId}`).slice(0, 32),
    CreateDate: new Date(Date.parse(o.createDate)).toISOString(),
    AttachedManagedPolicies: [
      ...(o.attached ?? []).map((PolicyArn) => ({ PolicyArn })),
      ...(o.attachedH ?? []).map((PolicyArn_h) => ({ PolicyArn_h })),
    ],
    UserPolicyList: [
      ...(o.inlineAdmin === true ? [{ PolicyDocument: ADMIN_DOCUMENT }] : []),
      ...(o.inlineScoped === true ? [{ PolicyDocument: SCOPED_DOCUMENT }] : []),
    ],
    GroupList_h: [...(o.groupsH ?? [])].sort(),
  };
  return iamRecord("iam.user", "AWS::IAM::User", stableId, idH, material, o);
}

export interface RoleRecordOpts extends RecordOpts {
  createDate: string;
  // The role's permissions boundary, keyed (material.PermissionsBoundary.PermissionsBoundaryArn_h).
  boundaryH?: KeyedHash;
}

// The keyed ARN a role record carries, as roleRecord writes it: what a run's self_principals_h would hold for it.
export const roleArnH = (stableId: string): KeyedHash => sha256Hex(`arn|${stableId}`).slice(0, 32) as KeyedHash;

export function roleRecord(stableId: string, idH: KeyedHash, o: RoleRecordOpts): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Arn_h: sha256Hex(`arn|${stableId}`).slice(0, 32),
    CreateDate: new Date(Date.parse(o.createDate)).toISOString(),
    MaxSessionDuration: 3600,
    AssumeRolePolicyDocument: {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["sts:AssumeRole"], Principal: { Service: ["ec2.amazonaws.com"] } }],
    },
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
    ...(o.boundaryH === undefined ? {} : { PermissionsBoundary: { PermissionsBoundaryArn_h: o.boundaryH } }),
  };
  return iamRecord("iam.role", "AWS::IAM::Role", stableId, idH, material, o);
}

export interface PolicyRecordOpts extends RecordOpts {
  attachmentCount: number;
  boundaryCount?: number;
  defaultAdmin: boolean;
  // An AWS-owned policy keeps its literal ARN in material (normalise/kinds.ts ARN spec).
  arn?: string;
}

// The default version is v2 so the rule must pick the flagged version, not the first listed.
export function policyRecord(stableId: string, idH: KeyedHash, o: PolicyRecordOpts): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    ...(o.arn === undefined ? { Arn_h: sha256Hex(`arn|${stableId}`).slice(0, 32) } : { Arn: o.arn }),
    DefaultVersionId: "v2",
    AttachmentCount: o.attachmentCount,
    PermissionsBoundaryUsageCount: o.boundaryCount ?? 0,
    IsAttachable: true,
    CreateDate: "2026-01-10T00:00:00.000Z",
    UpdateDate: T2,
    PolicyVersionList: [
      { VersionId: "v1", IsDefaultVersion: false, CreateDate: "2026-01-10T00:00:00.000Z", Document: SCOPED_DOCUMENT },
      {
        VersionId: "v2",
        IsDefaultVersion: true,
        CreateDate: T2,
        Document: o.defaultAdmin ? ADMIN_DOCUMENT : SCOPED_DOCUMENT,
      },
    ],
  };
  return iamRecord("iam.policy", "AWS::IAM::Policy", stableId, idH, material, {
    ...o,
    untrusted: o.untrusted ?? { "material.PolicyName": "STR#0003", "material.Path": "STR#0004" },
  });
}

export interface IdentityEventOpts extends EventOpts {
  request?: EventRequest;
  handle?: string;
}

// An identity/key-family event with request fields; the caller's handle is settable so two callers differ.
export function identityEvent(o: IdentityEventOpts): EventRecord {
  const { request, handle, ...rest } = o;
  const e = event(rest);
  return { ...e, principal: { ...e.principal, handle: handle ?? e.principal.handle }, request: request ?? {} };
}

export const caller = (o: IdentityEventOpts): EventRecord =>
  identityEvent({ principal_h: CALLER_H, handle: CALLER_HANDLE, type: "IAMUser", ...o });
export const deployer = (o: IdentityEventOpts): EventRecord =>
  identityEvent({
    principal_h: DEPLOYER_H,
    handle: DEPLOYER_HANDLE,
    type: "AssumedRole",
    is_deployer: true,
    invoked_by: "cloudformation.amazonaws.com",
    session_issuer_h: DEPLOYER_H,
    ...o,
  });

export function newChange(records: readonly EvidenceRecord[]): ChangeRecord[] {
  return records.map((r) => ({ eid: r.eid, kind: "NEW", changed_paths: [] }));
}

// Receipts with the controls an absence claim needs: on the global-region events scope, on iam.
export function receiptsWithControls(): CollectorReceipt[] {
  return [
    receipt("iam", { controls: [control("C3", "PASS")] }),
    receipt("cloudtrail-events", { controls: [control("C2", "PASS", { account: ACCOUNT, region: REGION })] }),
    ...healthyReceipts().filter((r) => r.collector !== "iam" && r.collector !== "cloudtrail-events"),
  ];
}

// --- scenarios ---------------------------------------------------------------------------------------------

// A non-deployer creates bob, attaches AdministratorAccess, mints a key and adds him to a group inside 15 min.
export function v003ChainEstate(): Scenario {
  const bob = userRecord("AIDAEXAMPLE0000000031", BOB_ID_H, { createDate: T0, attached: [ADMIN_POLICY_ARN] });
  return {
    evidence: [bob],
    changes: newChange([bob]),
    events: [
      caller({ tid: tidAt(0x1001), name: "CreateUser", time: T0, request: { userName: BOB } }),
      caller({
        tid: tidAt(0x1002),
        name: "AttachUserPolicy",
        time: at(T0, 30),
        request: { userName: BOB, policyArn: ADMIN_POLICY_ARN },
      }),
      caller({
        tid: tidAt(0x1003),
        name: "CreateAccessKey",
        time: at(T0, 61),
        request: { userName: BOB },
        response_key_h: MINTED_KEY_H,
      }),
      caller({
        tid: tidAt(0x1004),
        name: "AddUserToGroup",
        time: at(T0, 90),
        request: { userName: BOB, groupName: GROUP_HANDLE },
      }),
    ],
  };
}

// A non-deployer creates a role; the same caller flips the default version of an attached policy, and of a
// policy the iam snapshot does not carry.
export function v003RoleAndPolicyEstate(): Scenario {
  const role = roleRecord("AROAEXAMPLE0000000041", ROLE_ID_H, { createDate: T1 });
  const policy = policyRecord("ANPAEXAMPLE0000000051", POLICY_ID_H, {
    attachmentCount: 2,
    defaultAdmin: true,
    handle: POLICY_HANDLE,
  });
  return {
    evidence: [role, policy],
    changes: newChange([role]),
    events: [
      caller({ tid: tidAt(0x2001), name: "CreateRole", time: at(T1, 1), request: { roleName: "user-41" } }),
      caller({
        tid: tidAt(0x2002),
        name: "CreatePolicyVersion",
        time: T2,
        request: { policyArn: POLICY_HANDLE, setAsDefault: true },
      }),
      caller({
        tid: tidAt(0x2003),
        name: "SetDefaultPolicyVersion",
        time: at(T2, 5),
        request: { policyArn: UNKNOWN_POLICY_HANDLE, versionId: "v3" },
      }),
    ],
  };
}

// A new role trusted only by a service gets an inline policy (events carry only its digest), is used and is deleted
// inside one fully read hour. Nothing proves the policy harmless, so the creation keeps its Critical floor.
const SERVICE_ROLE_NAME_H: KeyedHash = "9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b";
const SERVICE_ROLE_ARN_H: KeyedHash = "9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c";
export function v003ServiceRoleInlineGrantEstate(): Pick<RuleCtxInput, "events" | "receipts" | "run"> {
  const named = (e: EventRecord): EventRecord => ({ ...e, lineage: { role_h: SERVICE_ROLE_NAME_H } });
  const use = identityEvent({
    tid: tidAt(0x7003),
    name: "ListRoles",
    time: at(T0, 600),
    read_only: true,
    type: "AssumedRole",
    principal_h: "9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d",
    session_issuer_h: SERVICE_ROLE_ARN_H,
    access_key_h: "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e",
    request: { "roleUse.issuerId_h": ROLE_ID_H },
  });
  return {
    events: [
      named(
        caller({
          tid: tidAt(0x7001),
          name: "CreateRole",
          time: T0,
          access_key_h: KEY_H2,
          request: { roleName: "user-45", "role.roleId_h": ROLE_ID_H, "role.serviceOnlyAtCreation": true },
        }),
      ),
      named(
        caller({
          tid: tidAt(0x7002),
          name: "PutRolePolicy",
          time: at(T0, 120),
          access_key_h: KEY_H2,
          request: {
            roleName: "user-45",
            policyName: "res-4545",
            "policyDocument.sha256": sha256Hex("an inline policy allowing every action"),
            "policyDocument.principal_any": false,
          },
        }),
      ),
      use,
      named(
        caller({
          tid: tidAt(0x7004),
          name: "DeleteRole",
          time: at(T0, 1200),
          access_key_h: KEY_H2,
          request: { roleName: "user-45" },
        }),
      ),
    ],
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events" && r.collector !== "iam"),
      receipt("cloudtrail-events", { controls: [control("C2", "PASS", { account: ACCOUNT, region: REGION })] }),
      receipt("iam", { controls: [control("C3", "PASS", { account: ACCOUNT, region: "global" })] }),
    ],
    run: { run_id: RUN_ID, hub_account: ACCOUNT, event_window: { from: T1, to: at(NOW, -900) } },
  };
}

// Intelligence: a person and the deploy role's own direct session each hand CloudFormation the deploy role; the
// pipeline (iac) does the same, and a person passes some other role: two DEPLOYER_ROLE_PASSED, nothing else.
const PASSED_ROLE_H: KeyedHash = "abababababababababababababababab";
export function v003DeployerPassEstate(): Scenario {
  const stack = (o: IdentityEventOpts): IdentityEventOpts => ({ source: "cloudformation.amazonaws.com", ...o });
  const passed = { roleARN_h: PASSED_ROLE_H, "roleARN.deployer": true };
  const direct = deployer(stack({ tid: tidAt(0x6002), name: "UpdateStack", time: at(T0, 60), request: passed }));
  delete direct.invoked_by;
  const iac = deployer(stack({ tid: tidAt(0x6003), name: "CreateStack", time: at(T0, 120), request: passed }));
  return {
    evidence: [],
    changes: [],
    events: [
      caller(stack({ tid: tidAt(0x6001), name: "CreateStack", time: T0, request: passed })),
      { ...direct, deployer_via: "direct" },
      { ...iac, deployer_via: "iac" },
      caller(
        stack({
          tid: tidAt(0x6004),
          name: "CreateChangeSet",
          time: at(T0, 180),
          request: { roleARN_h: PASSED_ROLE_H, "roleARN.deployer": false },
        }),
      ),
    ],
  };
}

// dave is new to the baseline with no creation event in a fully observed window; an old role is new to the
// baseline but predates the window; a deployer creates carol and only adds her to a group.
export function v003DiffEstate(): Scenario {
  const dave = userRecord("AIDAEXAMPLE0000000061", DAVE_ID_H, { createDate: at(T0, -7200) });
  const oldRole = roleRecord("AROAEXAMPLE0000000071", OLD_ROLE_ID_H, { createDate: "2026-01-01T00:00:00Z" });
  const carol = userRecord("AIDAEXAMPLE0000000032", CAROL_ID_H, { createDate: T0, groupsH: [GROUP_H] });
  return {
    evidence: [dave, oldRole, carol],
    changes: newChange([dave, oldRole, carol]),
    receipts: receiptsWithControls(),
    events: [
      deployer({ tid: tidAt(0x3001), name: "CreateUser", time: T0, request: { userName: CAROL } }),
      deployer({
        tid: tidAt(0x3002),
        name: "AddUserToGroup",
        time: at(T0, 10),
        request: { userName: CAROL, groupName: GROUP_HANDLE },
      }),
    ],
  };
}

// Everything decidable and benign: deployer creations, a non-admin attachment, a key outside the chain window,
// a denied CreateUser, policy-version flips by a deployer, without setAsDefault, or on a detached policy.
export function v003NegativeEstate(): Scenario {
  const erin = userRecord("AIDAEXAMPLE0000000033", ERIN_ID_H, { createDate: T0, attached: [READONLY_POLICY_ARN] });
  const attached = policyRecord("ANPAEXAMPLE0000000051", POLICY_ID_H, {
    attachmentCount: 2,
    defaultAdmin: true,
    handle: POLICY_HANDLE,
  });
  const detached = policyRecord("ANPAEXAMPLE0000000052", POLICY2_ID_H, {
    attachmentCount: 0,
    defaultAdmin: true,
    handle: POLICY2_HANDLE,
  });
  // The AWS-owned ReadOnlyAccess document the snapshot carries: the attachment is decided, not admin.
  const readOnly = policyRecord("ANPAAWSREADONLYACCESS00001", READONLY_ID_H, {
    attachmentCount: 1,
    defaultAdmin: false,
    arn: READONLY_POLICY_ARN,
  });
  return {
    evidence: [erin, attached, detached, readOnly],
    changes: newChange([erin]),
    events: [
      deployer({ tid: tidAt(0x4001), name: "CreateUser", time: T0, request: { userName: ERIN } }),
      deployer({
        tid: tidAt(0x4002),
        name: "AttachUserPolicy",
        time: at(T0, 20),
        request: { userName: ERIN, policyArn: READONLY_POLICY_ARN },
      }),
      deployer({
        tid: tidAt(0x4003),
        name: "CreateAccessKey",
        time: at(T0, 20 * 60),
        request: { userName: ERIN },
        response_key_h: MINTED_KEY_H,
      }),
      caller({
        tid: tidAt(0x4004),
        name: "CreateUser",
        time: at(T0, 300),
        request: { userName: "user-34" },
        error_code: "AccessDenied",
      }),
      deployer({
        tid: tidAt(0x4005),
        name: "CreatePolicyVersion",
        time: T2,
        request: { policyArn: POLICY_HANDLE, setAsDefault: true },
      }),
      caller({
        tid: tidAt(0x4006),
        name: "CreatePolicyVersion",
        time: at(T2, 60),
        request: { policyArn: POLICY_HANDLE, setAsDefault: false },
      }),
      caller({
        tid: tidAt(0x4007),
        name: "SetDefaultPolicyVersion",
        time: at(T2, 120),
        request: { policyArn: POLICY2_HANDLE, versionId: "v2" },
      }),
      caller({
        tid: tidAt(0x4008),
        name: "CreateLoginProfile",
        time: at(T2, 180),
        request: { userName: "user-35", passwordResetRequired: true },
      }),
    ],
  };
}

export interface V003Fixture {
  path: string;
  fixture: FixtureInput;
}

function fx(path: string, name: string, kind: FixtureKind, input: RuleCtxInput, expect: FixtureInput["expect"]) {
  return { path, fixture: { name, rule_id: "V-003", kind, input, expect } };
}

// The list tools/gen-rule-fixtures.ts writes; the paths are what src/rules/core/V-003.ts declares.
export function v003Fixtures(): V003Fixture[] {
  return [
    fx(
      "fixtures/rules/V-003/pos/user-chain-admin-and-key.json",
      "non-deployer creates a user, attaches AdministratorAccess and mints a key within 15 min; group step unobserved",
      "positive",
      baseInput(v003ChainEstate()),
      {
        findings: 1,
        severities: { USER_CHAIN: "critical" },
        facts: [
          {
            code: "USER_CHAIN",
            attach_admin: true,
            access_key: true,
            login_profile: false,
            inline_star: false,
            group_add: true,
            group_admin: "unobserved",
            record_joined: true,
            chain_steps: 2,
            by_deployer: false,
            credential_h: MINTED_KEY_H,
          },
        ],
        titles: ["IAM user privileged or credentialed within 15 minutes of creation"],
      },
    ),
    fx(
      "fixtures/rules/V-003/pos/role-and-policy-version.json",
      "non-deployer creates a role and flips the default version of an attached policy and of an unseen policy",
      "positive",
      baseInput(v003RoleAndPolicyEstate()),
      {
        findings: 3,
        severities: { NEW_ROLE_BY_NON_DEPLOYER: "critical", POLICY_DEFAULT_VERSION: "critical" },
        facts: [
          { code: "NEW_ROLE_BY_NON_DEPLOYER", record_joined: true, target_h: ROLE_ID_H, by_deployer: false },
          { code: "POLICY_DEFAULT_VERSION", attachment_count: 2, policy_joined: true, default_grants_all: true },
          { code: "POLICY_DEFAULT_VERSION_UNOBSERVED", policy_joined: false },
        ],
        titles: [
          "IAM role created",
          "Default policy version changed on an attached policy",
          "Default policy version changed: policy attachment unobserved",
        ],
      },
    ),
    fx(
      "fixtures/rules/V-003/pos/unwitnessed-principal-and-group-unobserved.json",
      "a user new to the baseline with no creation event, an old role new to the baseline, a deployer group-only chain",
      "positive",
      baseInput(v003DiffEstate()),
      {
        findings: 3,
        severities: { PRINCIPAL_UNWITNESSED: "critical" },
        facts: [
          { code: "PRINCIPAL_UNWITNESSED", absence_based: true, target_kind: "user", target_h: DAVE_ID_H },
          { code: "PRINCIPAL_UNWITNESSED_UNOBSERVED", target_kind: "role", count: 1, outside_window: 1 },
          { code: "USER_CHAIN_UNOBSERVED", group_add: true, by_deployer: true, record_joined: true },
        ],
        titles: [
          "IAM principal new since baseline with no creation event witnessed",
          "IAM principals new since baseline whose creation the lookup window cannot witness",
          "IAM user changed within 15 minutes of creation: privilege unobserved",
        ],
      },
    ),
    fx(
      "fixtures/rules/V-003/pos/deployer-role-passed.json",
      "a person and the deploy role's direct session pass the deploy role to CloudFormation; the pipeline's own pass is quiet",
      "positive",
      baseInput(v003DeployerPassEstate()),
      {
        findings: 2,
        severities: { DEPLOYER_ROLE_PASSED: "high" },
        facts: [
          { code: "DEPLOYER_ROLE_PASSED", event_name: "CreateStack", caller_deployer_via: "none", by_deployer: false },
          { code: "DEPLOYER_ROLE_PASSED", event_name: "UpdateStack", caller_deployer_via: "direct", by_deployer: true },
        ],
        titles: ["Deployer role passed to CloudFormation", "Deployer role passed to CloudFormation"],
      },
    ),
    fx(
      "fixtures/rules/V-003/pos/service-role-inline-grant-used-deleted.json",
      "a service-trust role gets an inline policy, is used and is deleted within the hour by its creator",
      "positive",
      baseInput(v003ServiceRoleInlineGrantEstate()),
      {
        findings: 1,
        severities: { NEW_ROLE_BY_NON_DEPLOYER: "critical" },
        facts: [
          {
            code: "NEW_ROLE_BY_NON_DEPLOYER",
            role_service_trust_at_creation: true,
            role_iam_change_history: "covered",
            role_policy_changes_observed: true,
            role_use: "observed",
            role_current: "absent",
          },
        ],
        titles: ["IAM role created"],
      },
    ),
    fx(
      "fixtures/rules/V-003/neg/deployer-creations-and-detached-policies.json",
      "deployer creations, a non-admin attachment, a late key, a denied CreateUser and benign policy-version events",
      "negative",
      baseInput(v003NegativeEstate()),
      { findings: 0 },
    ),
    fx(
      "fixtures/rules/V-003/empty/iam-receipt-failed.json",
      "iam collector FAILED: the rule is UNOBSERVED, never clean",
      "empty",
      baseInput({
        ...v003ChainEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      { findings: 0, unobserved: true, skipped: true },
    ),
    fx(
      "fixtures/rules/V-003/empty/events-receipt-failed.json",
      "cloudtrail-events FAILED: no identity or key family was read, the rule is UNOBSERVED",
      "empty",
      baseInput({
        ...v003ChainEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      { findings: 0, unobserved: true, skipped: true },
    ),
  ];
}
