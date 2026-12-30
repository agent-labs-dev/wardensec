import { AwsError } from "../http.js";
import type { Page } from "../protocol.js";
import { ProtocolInputError } from "../protocol.js";
import { type QueryInput, type QueryValue, queryClient } from "../query.js";
import {
  blob,
  bool,
  consistentPage,
  type Field,
  int,
  list,
  map,
  opt,
  req,
  type StringShape,
  str,
  struct,
  time,
} from "../shape.js";
import type { XmlLimits } from "../xml.js";
import {
  ARN,
  checkPattern,
  checkToken,
  clientOptionsAt,
  malformedAnswer,
  partitionEndpoint,
  type ServiceOptions,
} from "./service.js";

// IAM (query): the reads the Witness reader role's `Plane` and `Census` statements allow, the two the Witness's
// self-audit makes in its own account (3.2: GetAccountSummary, ListRoles), and the reads and writes the Defend act
// role's `ReadTarget`, `ReadPolicyDocs`, `Quarantine`, `QuarantineBoundary` and `Deactivate` statements allow.

const VERSION = "2010-05-08";
const SERVICE = "iam";

const ROLE_NAME = /^[\w+=,.@-]{1,64}$/;
const POLICY_NAME = /^[\w+=,.@-]{1,128}$/;
const PATH_PREFIX = /^\/[\x21-\x7e]{0,511}$/;
const VERSION_ID = /^v[1-9][0-9]{0,8}(\.[A-Za-z0-9-]{0,64})?$/;
const IAM_ID = /^[A-Z0-9]{16,128}$/;
const IAM_PATH = /^\/([\x21-\x7e]{0,510}\/)?$/;
const ACCOUNT_SUMMARY_KEY = /^[A-Za-z]{1,64}$/;
const USER_NAME = /^[\w+=,.@-]{1,64}$/;
// A managed policy, customer (an account) or AWS's: arn:<partition>:iam::<account|aws>:policy/<path><name>.
const POLICY_ARN = /^arn:aws(-[a-z]+)*:iam::(\d{12}|aws):policy\/([\x21-\x7e]{0,510}\/)?[\w+=,.@-]{1,128}$/;
const ACCESS_KEY_ID = /^[A-Z0-9]{16,128}$/;
// IAM accepts Unicode letters, digits, spaces and _.:/=+-@ in tags. The writer sends only the ASCII part of that.
const TAG_KEY = /^[A-Za-z0-9 _.:/=+@-]{1,128}$/;
const TAG_VALUE = /^[A-Za-z0-9 _.:/=+@-]{0,256}$/;
const MAX_TAGS_PER_CALL = 50;

// Percent-encoded documents: an inline policy is up to 10,240 characters, which encoding can triple.
const DOCUMENT_TEXT = 131_072;
const DOCUMENT_LIMITS: XmlLimits = Object.freeze({ maxDepth: 16, maxElements: 200_000, maxTextChars: DOCUMENT_TEXT });
// A whole-account page of authorisation details: up to 1,000 entries, each with its documents.
const DETAILS_BYTES = 32 * 1024 * 1024;
const DETAILS_LIMITS: XmlLimits = Object.freeze({ maxDepth: 16, maxElements: 2_000_000, maxTextChars: DOCUMENT_TEXT });
// The credential report: one CSV row per user, base64 in one element.
const REPORT_BYTES = 48 * 1024 * 1024;
const REPORT_LIMITS: XmlLimits = Object.freeze({ maxDepth: 8, maxElements: 64, maxTextChars: 46 * 1024 * 1024 });
const REPORT_MAX_BYTES = 32 * 1024 * 1024;

export interface Tag {
  readonly key: string;
  readonly value: string;
}

export interface AttachedPolicy {
  readonly policyName: string;
  readonly policyArn: string;
}

export interface InlinePolicy {
  readonly policyName: string;
  // The decoded document, as IAM holds it.
  readonly document: string;
}

export interface Role {
  readonly path: string;
  readonly roleName: string;
  readonly roleId: string;
  readonly arn: string;
  readonly createDate: Date;
  readonly assumeRolePolicyDocument: string | null;
  readonly description: string | null;
  readonly maxSessionDuration: number | null;
  readonly permissionsBoundaryArn: string | null;
  readonly tags: readonly Tag[];
  readonly lastUsedDate: Date | null;
}

export interface ManagedPolicy {
  readonly policyName: string;
  readonly policyId: string;
  readonly arn: string;
  readonly path: string;
  readonly defaultVersionId: string;
  readonly attachmentCount: number;
  readonly permissionsBoundaryUsageCount: number;
  readonly isAttachable: boolean;
  readonly createDate: Date;
  readonly updateDate: Date;
}

export interface PolicyVersion {
  readonly versionId: string;
  readonly isDefaultVersion: boolean;
  readonly document: string;
  readonly createDate: Date | null;
}

/** A policy version named without its document: list answers, and a create's acknowledgement. */
export interface PolicyVersionRef {
  readonly versionId: string;
  readonly isDefaultVersion: boolean;
  readonly createDate?: Date | null;
}

export interface UserDetail {
  readonly path: string;
  readonly userName: string;
  readonly userId: string;
  readonly arn: string;
  readonly createDate: Date;
  readonly inlinePolicies: readonly InlinePolicy[];
  readonly groups: readonly string[];
  readonly attachedPolicies: readonly AttachedPolicy[];
  readonly permissionsBoundaryArn: string | null;
  readonly tags: readonly Tag[];
}

export interface GroupDetail {
  readonly path: string;
  readonly groupName: string;
  readonly groupId: string;
  readonly arn: string;
  readonly createDate: Date;
  readonly inlinePolicies: readonly InlinePolicy[];
  readonly attachedPolicies: readonly AttachedPolicy[];
}

export interface RoleDetail {
  readonly path: string;
  readonly roleName: string;
  readonly roleId: string;
  readonly arn: string;
  readonly createDate: Date;
  readonly assumeRolePolicyDocument: string | null;
  readonly inlinePolicies: readonly InlinePolicy[];
  readonly attachedPolicies: readonly AttachedPolicy[];
  readonly permissionsBoundaryArn: string | null;
  readonly tags: readonly Tag[];
  readonly lastUsedDate: Date | null;
}

export interface ManagedPolicyDetail extends ManagedPolicy {
  readonly versions: readonly PolicyVersion[];
}

export type AuthorizationEntity = "User" | "Role" | "Group" | "LocalManagedPolicy" | "AWSManagedPolicy";
const ENTITIES: ReadonlySet<string> = new Set<AuthorizationEntity>([
  "User",
  "Role",
  "Group",
  "LocalManagedPolicy",
  "AWSManagedPolicy",
]);

// One page of GetAccountAuthorizationDetails: four lists at once, so it is not a Page of one kind.
export interface AuthorizationDetailsPage {
  readonly users: readonly UserDetail[];
  readonly groups: readonly GroupDetail[];
  readonly roles: readonly RoleDetail[];
  readonly policies: readonly ManagedPolicyDetail[];
  readonly next: string | null;
}

export type ReportGeneration = "STARTED" | "INPROGRESS" | "COMPLETE";

// What GetCredentialReport found. Only `ready` holds a report; the others say why there is none, and none of them is
// an empty report.
export type CredentialReport =
  | { readonly state: "ready"; readonly content: Buffer; readonly format: "text/csv"; readonly generatedTime: Date }
  | { readonly state: "not_present" | "expired" | "in_progress" };

export interface AccessKey {
  readonly userName: string;
  readonly accessKeyId: string;
  readonly status: "Active" | "Inactive";
  readonly createDate: Date | null;
}

export interface AccessKeyLastUsed {
  readonly userName: string;
  readonly lastUsedDate: Date | null;
  readonly serviceName: string | null;
  readonly region: string | null;
}

export interface User {
  readonly path: string;
  readonly userName: string;
  readonly userId: string;
  readonly arn: string;
  readonly createDate: Date;
  readonly permissionsBoundaryArn: string | null;
  readonly tags: readonly Tag[];
  readonly passwordLastUsed: Date | null;
}

export interface InstanceProfile {
  readonly instanceProfileName: string;
  readonly instanceProfileId: string;
  readonly arn: string;
  readonly path: string;
}

// Whether a user has a console password.
export type LoginProfile =
  | { readonly state: "present"; readonly createDate: Date; readonly passwordResetRequired: boolean }
  | { readonly state: "absent" };

// What a write returns: the request id AWS gave it, which CloudTrail records, or null when AWS gave none.
export interface Written {
  readonly requestId: string | null;
}

export type AccessKeyStatus = "Active" | "Inactive";

export interface IamEvaluation {
  EvalActionName: string;
  EvalResourceName: string;
  EvalDecision: string;
  MissingContextValues: readonly string[] | null;
  ResourceSpecificResults:
    | readonly {
        EvalResourceName: string;
        EvalResourceDecision: string;
        MissingContextValues: readonly string[] | null;
      }[]
    | null;
}

export interface IamClient {
  simulatePathAccess(
    principal: string,
    actions: readonly string[],
    resources: readonly string[],
    token: string | null,
    signal?: AbortSignal,
  ): Promise<Page<IamEvaluation>>;
  getRole(roleName: string): Promise<Role>;
  listRoles(pathPrefix: string | null, token: string | null, signal?: AbortSignal): Promise<Page<Role>>;
  mayPassRole(principal: string, target: string, signal?: AbortSignal): Promise<boolean>;
  /** the account's users, one page; the gate reads unique ids to ARNs from it. */
  listUsers(pathPrefix: string | null, token: string | null, signal?: AbortSignal): Promise<Page<User>>;
  listRoleTags(roleName: string, token: string | null): Promise<Page<Tag>>;
  listAttachedRolePolicies(roleName: string, token: string | null): Promise<Page<AttachedPolicy>>;
  listRolePolicies(roleName: string, token: string | null): Promise<Page<string>>;
  getRolePolicy(roleName: string, policyName: string): Promise<InlinePolicy>;
  getPolicy(policyArn: string): Promise<ManagedPolicy>;
  getPolicyVersion(policyArn: string, versionId: string): Promise<PolicyVersion>;
  getAccountSummary(): Promise<Readonly<Record<string, number>>>;
  getAccountAuthorizationDetails(
    filter: readonly AuthorizationEntity[],
    token: string | null,
  ): Promise<AuthorizationDetailsPage>;
  generateCredentialReport(): Promise<ReportGeneration>;
  getCredentialReport(): Promise<CredentialReport>;

  // Defend's target reads (`ReadTarget`).
  getUser(userName: string): Promise<User>;
  listUserTags(userName: string, token: string | null): Promise<Page<Tag>>;
  listAttachedUserPolicies(userName: string, token: string | null): Promise<Page<AttachedPolicy>>;
  listAccessKeys(userName: string, token: string | null): Promise<Page<AccessKey>>;
  getAccessKeyLastUsed(accessKeyId: string): Promise<AccessKeyLastUsed>;
  listInstanceProfilesForRole(roleName: string, token: string | null): Promise<Page<InstanceProfile>>;
  getLoginProfile(userName: string): Promise<LoginProfile>;

  // Defend's writes (3.10 `Quarantine`, `QuarantineBoundary`, `Deactivate`).
  attachRolePolicy(roleName: string, policyArn: string): Promise<Written>;
  detachRolePolicy(roleName: string, policyArn: string): Promise<Written>;
  attachUserPolicy(userName: string, policyArn: string): Promise<Written>;
  detachUserPolicy(userName: string, policyArn: string): Promise<Written>;
  putRolePermissionsBoundary(roleName: string, policyArn: string): Promise<Written>;
  deleteRolePermissionsBoundary(roleName: string): Promise<Written>;
  putUserPermissionsBoundary(userName: string, policyArn: string): Promise<Written>;
  deleteUserPermissionsBoundary(userName: string): Promise<Written>;
  tagRole(roleName: string, tags: readonly Tag[]): Promise<Written>;
  untagRole(roleName: string, keys: readonly string[]): Promise<Written>;
  tagUser(userName: string, tags: readonly Tag[]): Promise<Written>;
  untagUser(userName: string, keys: readonly string[]): Promise<Written>;
  // The user is always named, so the key is changed only if it is that user's.
  updateAccessKey(userName: string, accessKeyId: string, status: AccessKeyStatus): Promise<Written>;

  // The deploy window fuse's version writes: the administrator-owned fuse clock makes these on its hosting's one fuse policy.
  createPolicyVersion(policyArn: string, document: string): Promise<PolicyVersionRef>;
  deletePolicyVersion(policyArn: string, versionId: string): Promise<Written>;
  listPolicyVersions(policyArn: string, token?: string | null): Promise<Page<PolicyVersionRef>>;

  // The fence writer's calls: only wardensec-fence-writer's own role makes these.
  putRolePolicy(roleName: string, policyName: string, document: string): Promise<Written>;
  deleteRolePolicy(roleName: string, policyName: string): Promise<Written>;
  getUserPolicy(userName: string, policyName: string): Promise<InlinePolicy>;
  putUserPolicy(userName: string, policyName: string, document: string): Promise<Written>;
  deleteUserPolicy(userName: string, policyName: string): Promise<Written>;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Shapes.

const Name: StringShape = str({ pattern: /^[\w+=,.@-]{1,128}$/ });
const Arn: StringShape = str({ pattern: ARN });
const Id: StringShape = str({ pattern: IAM_ID });
const Path: StringShape = str({ pattern: IAM_PATH });
const Document: StringShape = str({ maxLength: DOCUMENT_TEXT });
const Marker = str({ maxLength: 8192 });

const TAG = struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) });
const Tags = opt(list(TAG, { maxItems: 50 }));
const ATTACHED = struct({ PolicyName: req(Name), PolicyArn: req(Arn) });
const INLINE = struct({ PolicyName: req(Name), PolicyDocument: req(Document) });
const BOUNDARY = opt(
  struct({ PermissionsBoundaryType: opt(str({ maxLength: 64 })), PermissionsBoundaryArn: opt(Arn) }),
);
const LAST_USED = opt(struct({ LastUsedDate: opt(time()), Region: opt(str({ maxLength: 64 })) }));

const PAGING = { IsTruncated: req(bool()), Marker: opt(Marker), NextToken: opt(Marker) } satisfies Record<
  string,
  Field
>;

const ROLE = struct({
  Path: req(Path),
  RoleName: req(str({ pattern: ROLE_NAME })),
  RoleId: req(Id),
  Arn: req(Arn),
  CreateDate: req(time()),
  AssumeRolePolicyDocument: opt(Document),
  Description: opt(str({ maxLength: 1000 })),
  MaxSessionDuration: opt(int()),
  PermissionsBoundary: BOUNDARY,
  Tags,
  RoleLastUsed: LAST_USED,
});

const POLICY_FIELDS = {
  PolicyName: req(Name),
  PolicyId: req(Id),
  Arn: req(Arn),
  Path: req(Path),
  DefaultVersionId: req(str({ pattern: VERSION_ID })),
  AttachmentCount: req(int()),
  PermissionsBoundaryUsageCount: opt(int()),
  IsAttachable: req(bool()),
  CreateDate: req(time()),
  UpdateDate: req(time()),
};
const POLICY = struct(POLICY_FIELDS);

const VERSION_SHAPE = struct({
  Document: opt(Document),
  VersionId: req(str({ pattern: VERSION_ID })),
  IsDefaultVersion: req(bool()),
  CreateDate: opt(time()),
});

const USER_DETAIL = struct({
  Path: req(Path),
  UserName: req(Name),
  UserId: req(Id),
  Arn: req(Arn),
  CreateDate: req(time()),
  UserPolicyList: opt(list(INLINE, { maxItems: 1000 })),
  GroupList: opt(list(Name, { maxItems: 300 })),
  AttachedManagedPolicies: opt(list(ATTACHED, { maxItems: 1000 })),
  PermissionsBoundary: BOUNDARY,
  Tags,
});

const GROUP_DETAIL = struct({
  Path: req(Path),
  GroupName: req(Name),
  GroupId: req(Id),
  Arn: req(Arn),
  CreateDate: req(time()),
  GroupPolicyList: opt(list(INLINE, { maxItems: 1000 })),
  AttachedManagedPolicies: opt(list(ATTACHED, { maxItems: 1000 })),
});

const ROLE_DETAIL = struct({
  Path: req(Path),
  RoleName: req(str({ pattern: ROLE_NAME })),
  RoleId: req(Id),
  Arn: req(Arn),
  CreateDate: req(time()),
  AssumeRolePolicyDocument: opt(Document),
  RolePolicyList: opt(list(INLINE, { maxItems: 1000 })),
  AttachedManagedPolicies: opt(list(ATTACHED, { maxItems: 1000 })),
  PermissionsBoundary: BOUNDARY,
  Tags,
  RoleLastUsed: LAST_USED,
});

const USER = struct({
  Path: req(Path),
  UserName: req(str({ pattern: USER_NAME })),
  UserId: req(Id),
  Arn: req(Arn),
  CreateDate: req(time()),
  PasswordLastUsed: opt(time()),
  PermissionsBoundary: BOUNDARY,
  Tags,
});

const ACCESS_KEY = struct({
  UserName: req(str({ pattern: USER_NAME })),
  AccessKeyId: req(str({ pattern: ACCESS_KEY_ID })),
  Status: req(str({ pattern: /^(Active|Inactive)$/ })),
  CreateDate: opt(time()),
});

const INSTANCE_PROFILE = struct({
  Path: req(Path),
  InstanceProfileName: req(Name),
  InstanceProfileId: req(Id),
  Arn: req(Arn),
});

const NO_OUTPUT = struct({});

const POLICY_DETAIL = struct({ ...POLICY_FIELDS, PolicyVersionList: opt(list(VERSION_SHAPE, { maxItems: 5 })) });

// ---------------------------------------------------------------------------------------------------------------
//
// Readers.

interface Answered {
  readonly status: number;
  readonly requestId: string | null;
}

function decoder(operation: string, r: Answered) {
  return (encoded: string): string => {
    try {
      return decodeURIComponent(encoded);
    } catch {
      throw malformedAnswer(SERVICE, operation, r);
    }
  };
}

// The marker of the next page, or null at the end. A page IAM says is cut short must say where to go on.
function nextMarker(
  operation: string,
  r: Answered,
  v: { readonly IsTruncated: boolean | null; readonly Marker: string | null; readonly NextToken: string | null },
): string | null {
  if (v.NextToken !== null || !consistentPage(v.IsTruncated, v.Marker)) throw malformedAnswer(SERVICE, operation, r);
  return v.Marker;
}

type TagValue = { readonly Key: string; readonly Value: string };
function tagsOf(t: readonly TagValue[] | null): Tag[] {
  return (t ?? []).map((x) => ({ key: x.Key, value: x.Value }));
}

type AttachedValue = { readonly PolicyName: string; readonly PolicyArn: string };
function attachedOf(a: readonly AttachedValue[] | null): AttachedPolicy[] {
  return (a ?? []).map((x) => ({ policyName: x.PolicyName, policyArn: x.PolicyArn }));
}

type InlineValue = { readonly PolicyName: string; readonly PolicyDocument: string };
function inlineOf(a: readonly InlineValue[] | null, decode: (s: string) => string): InlinePolicy[] {
  return (a ?? []).map((x) => ({ policyName: x.PolicyName, document: decode(x.PolicyDocument) }));
}

type BoundaryValue = { readonly PermissionsBoundaryArn: string | null } | null;
type LastUsedValue = { readonly LastUsedDate: Date | null } | null;

type PolicyValue = {
  readonly PolicyName: string;
  readonly PolicyId: string;
  readonly Arn: string;
  readonly Path: string;
  readonly DefaultVersionId: string;
  readonly AttachmentCount: number;
  readonly PermissionsBoundaryUsageCount: number | null;
  readonly IsAttachable: boolean;
  readonly CreateDate: Date;
  readonly UpdateDate: Date;
};
function policyOf(p: PolicyValue): ManagedPolicy {
  return {
    policyName: p.PolicyName,
    policyId: p.PolicyId,
    arn: p.Arn,
    path: p.Path,
    defaultVersionId: p.DefaultVersionId,
    attachmentCount: p.AttachmentCount,
    permissionsBoundaryUsageCount: p.PermissionsBoundaryUsageCount ?? 0,
    isAttachable: p.IsAttachable,
    createDate: p.CreateDate,
    updateDate: p.UpdateDate,
  };
}

type VersionValue = {
  readonly Document: string | null;
  readonly VersionId: string;
  readonly IsDefaultVersion: boolean;
  readonly CreateDate: Date | null;
};

const REPORT_ABSENT: Readonly<Record<string, "not_present" | "expired" | "in_progress">> = Object.freeze({
  ReportNotPresent: "not_present",
  ReportExpired: "expired",
  ReportInProgress: "in_progress",
});

export function iamClient(opts: ServiceOptions): IamClient {
  const endpoint = partitionEndpoint(SERVICE, { host: "iam.amazonaws.com", signingRegion: "us-east-1" }, opts);
  const client = queryClient({ ...clientOptionsAt(endpoint, opts), version: VERSION, flavor: "query" });

  const roleName = (v: string): string => checkPattern(v, ROLE_NAME, "role name");
  const policyArn = (v: string): string => checkPattern(v, ARN, "policy ARN");

  function roleOf(
    v: {
      readonly Path: string;
      readonly RoleName: string;
      readonly RoleId: string;
      readonly Arn: string;
      readonly CreateDate: Date;
      readonly AssumeRolePolicyDocument: string | null;
      readonly Description: string | null;
      readonly MaxSessionDuration: number | null;
      readonly PermissionsBoundary: BoundaryValue;
      readonly Tags: readonly TagValue[] | null;
      readonly RoleLastUsed: LastUsedValue;
    },
    decode: (s: string) => string,
  ): Role {
    return {
      path: v.Path,
      roleName: v.RoleName,
      roleId: v.RoleId,
      arn: v.Arn,
      createDate: v.CreateDate,
      assumeRolePolicyDocument: v.AssumeRolePolicyDocument === null ? null : decode(v.AssumeRolePolicyDocument),
      description: v.Description,
      maxSessionDuration: v.MaxSessionDuration,
      permissionsBoundaryArn: v.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
      tags: tagsOf(v.Tags),
      lastUsedDate: v.RoleLastUsed?.LastUsedDate ?? null,
    };
  }

  function paged(input: QueryInput, token: string | null): QueryInput {
    return { ...input, Marker: checkToken(token) };
  }

  function underPath(prefix: string | null, token: string | null): QueryInput {
    const PathPrefix = prefix === null ? undefined : checkPattern(prefix, PATH_PREFIX, "path prefix");
    return paged({ PathPrefix }, token);
  }

  const userName = (v: string): string => checkPattern(v, USER_NAME, "user name");
  const managedPolicyArn = (v: string): string => checkPattern(v, POLICY_ARN, "managed policy ARN");

  function tagsIn(tags: readonly Tag[]): QueryValue[] {
    if (!Array.isArray(tags) || tags.length < 1 || tags.length > MAX_TAGS_PER_CALL) {
      throw new ProtocolInputError("tags are empty or too many");
    }
    const keys = new Set<string>();
    return tags.map((t) => {
      const key = checkPattern(t.key, TAG_KEY, "tag key");
      if (keys.has(key)) throw new ProtocolInputError("a tag key is repeated");
      keys.add(key);
      return { Key: key, Value: checkPattern(t.value, TAG_VALUE, "tag value") };
    });
  }

  // An inline policy document: at most IAM's 10,240-character role policy limit, sent as is.
  function documentIn(document: string): string {
    if (typeof document !== "string" || document.length < 1 || document.length > 10_240) {
      throw new ProtocolInputError("a policy document is 1 to 10,240 characters");
    }
    return document;
  }

  function keysIn(keys: readonly string[]): string[] {
    if (!Array.isArray(keys) || keys.length < 1 || keys.length > MAX_TAGS_PER_CALL) {
      throw new ProtocolInputError("tag keys are empty or too many");
    }
    const out = keys.map((k) => checkPattern(k, TAG_KEY, "tag key"));
    if (new Set(out).size !== out.length) throw new ProtocolInputError("a tag key is repeated");
    return out;
  }

  // The input is built inside the call, so an input refused before any request rejects the promise.
  async function write(operation: string, input: () => QueryInput): Promise<Written> {
    const r = await client.call(operation, input(), NO_OUTPUT);
    return { requestId: r.requestId };
  }

  return {
    async getRole(name) {
      const r = await client.call("GetRole", { RoleName: roleName(name) }, struct({ Role: req(ROLE) }), {
        xmlLimits: DOCUMENT_LIMITS,
      });
      return roleOf(r.value.Role, decoder("GetRole", r));
    },

    async listRoles(pathPrefix, token, signal) {
      const r = await client.call(
        "ListRoles",
        underPath(pathPrefix, token),
        struct({ Roles: req(list(ROLE, { maxItems: 1000 })), ...PAGING }),
        { xmlLimits: DOCUMENT_LIMITS, maxResponseBytes: DETAILS_BYTES, signal },
      );
      const decode = decoder("ListRoles", r);
      return { items: r.value.Roles.map((v) => roleOf(v, decode)), next: nextMarker("ListRoles", r, r.value) };
    },

    async simulatePathAccess(principal, actions, resources, token, signal) {
      const r = await client.call(
        "SimulatePrincipalPolicy",
        paged(
          {
            PolicySourceArn: checkPattern(principal, ARN, "policy source ARN"),
            ActionNames: [...actions],
            ResourceArns: [...resources],
          },
          token,
        ),
        struct({
          EvaluationResults: req(
            list(
              struct({
                EvalActionName: req(str()),
                EvalResourceName: req(str()),
                EvalDecision: req(str()),
                MissingContextValues: opt(list(str())),
                ResourceSpecificResults: opt(
                  list(
                    struct({
                      EvalResourceName: req(str()),
                      EvalResourceDecision: req(str()),
                      MissingContextValues: opt(list(str())),
                    }),
                  ),
                ),
              }),
              { maxItems: 1000 },
            ),
          ),
          ...PAGING,
        }),
        { signal },
      );
      return { items: r.value.EvaluationResults, next: nextMarker("SimulatePrincipalPolicy", r, r.value) };
    },

    async mayPassRole(principal, target, signal) {
      const r = await client.call(
        "SimulatePrincipalPolicy",
        {
          PolicySourceArn: checkPattern(principal, ARN, "policy source ARN"),
          ActionNames: ["iam:PassRole"],
          ResourceArns: [checkPattern(target, ARN, "target role ARN")],
          ContextEntries: [
            {
              ContextKeyName: "iam:PassedToService",
              ContextKeyType: "string",
              ContextKeyValues: ["cloudformation.amazonaws.com"],
            },
          ],
        },
        struct({
          EvaluationResults: req(
            list(
              struct({
                EvalDecision: req(str()),
                MissingContextValues: opt(list(str({ maxLength: 2048 }), { maxItems: 256 })),
              }),
              { maxItems: 1 },
            ),
          ),
          ...PAGING,
        }),
        { signal },
      );
      const evaluation = r.value.EvaluationResults[0];
      const decision = evaluation?.EvalDecision;
      if (
        nextMarker("SimulatePrincipalPolicy", r, r.value) !== null ||
        !["allowed", "implicitDeny", "explicitDeny"].includes(decision ?? "")
      )
        throw new Error("IAM did not return the role simulation");
      return decision === "allowed" || Boolean(evaluation?.MissingContextValues?.length);
    },

    async listUsers(pathPrefix, token, signal) {
      const r = await client.call(
        "ListUsers",
        underPath(pathPrefix, token),
        struct({ Users: req(list(USER, { maxItems: 1000 })), ...PAGING }),
        { xmlLimits: DOCUMENT_LIMITS, maxResponseBytes: DETAILS_BYTES, signal },
      );
      return {
        items: r.value.Users.map((u) => ({
          path: u.Path,
          userName: u.UserName,
          userId: u.UserId,
          arn: u.Arn,
          createDate: u.CreateDate,
          permissionsBoundaryArn: u.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
          tags: tagsOf(u.Tags),
          passwordLastUsed: u.PasswordLastUsed,
        })),
        next: nextMarker("ListUsers", r, r.value),
      };
    },

    async listRoleTags(name, token) {
      const r = await client.call(
        "ListRoleTags",
        paged({ RoleName: roleName(name) }, token),
        struct({ Tags: req(list(TAG, { maxItems: 50 })), ...PAGING }),
      );
      return { items: tagsOf(r.value.Tags), next: nextMarker("ListRoleTags", r, r.value) };
    },

    async listAttachedRolePolicies(name, token) {
      const r = await client.call(
        "ListAttachedRolePolicies",
        paged({ RoleName: roleName(name) }, token),
        struct({
          AttachedPolicies: req(list(ATTACHED, { maxItems: 1000 })),
          ...PAGING,
        }),
      );
      return {
        items: attachedOf(r.value.AttachedPolicies),
        next: nextMarker("ListAttachedRolePolicies", r, r.value),
      };
    },

    async listRolePolicies(name, token) {
      const r = await client.call(
        "ListRolePolicies",
        paged({ RoleName: roleName(name) }, token),
        struct({ PolicyNames: req(list(Name, { maxItems: 1000 })), ...PAGING }),
      );
      return { items: [...r.value.PolicyNames], next: nextMarker("ListRolePolicies", r, r.value) };
    },

    async getRolePolicy(name, policyName) {
      const r = await client.call(
        "GetRolePolicy",
        { RoleName: roleName(name), PolicyName: checkPattern(policyName, POLICY_NAME, "policy name") },
        struct({ RoleName: req(str({ pattern: ROLE_NAME })), PolicyName: req(Name), PolicyDocument: req(Document) }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      return { policyName: r.value.PolicyName, document: decoder("GetRolePolicy", r)(r.value.PolicyDocument) };
    },

    async getPolicy(arn) {
      const r = await client.call("GetPolicy", { PolicyArn: policyArn(arn) }, struct({ Policy: req(POLICY) }));
      return policyOf(r.value.Policy);
    },

    async getPolicyVersion(arn, versionId) {
      const r = await client.call(
        "GetPolicyVersion",
        { PolicyArn: policyArn(arn), VersionId: checkPattern(versionId, VERSION_ID, "policy version") },
        struct({ PolicyVersion: req(VERSION_SHAPE) }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      const v = r.value.PolicyVersion;
      // A version asked for by id must carry its document.
      if (v.Document === null) throw malformedAnswer(SERVICE, "GetPolicyVersion", r);
      return {
        versionId: v.VersionId,
        isDefaultVersion: v.IsDefaultVersion,
        document: decoder("GetPolicyVersion", r)(v.Document),
        createDate: v.CreateDate,
      };
    },

    async getAccountSummary() {
      const r = await client.call(
        "GetAccountSummary",
        {},
        struct({ SummaryMap: req(map(int(), { maxEntries: 128 })) }),
      );
      for (const k of Object.keys(r.value.SummaryMap)) {
        if (!ACCOUNT_SUMMARY_KEY.test(k)) throw malformedAnswer(SERVICE, "GetAccountSummary", r);
      }
      return r.value.SummaryMap;
    },

    async getAccountAuthorizationDetails(filter, token) {
      const seen = new Set<string>();
      for (const f of filter) {
        if (!ENTITIES.has(f) || seen.has(f)) throw new ProtocolInputError("filter holds an unknown or repeated entity");
        seen.add(f);
      }
      const r = await client.call(
        "GetAccountAuthorizationDetails",
        { Filter: filter.length === 0 ? undefined : [...filter], Marker: checkToken(token) },
        struct({
          UserDetailList: opt(list(USER_DETAIL, { maxItems: 1000 })),
          GroupDetailList: opt(list(GROUP_DETAIL, { maxItems: 1000 })),
          RoleDetailList: opt(list(ROLE_DETAIL, { maxItems: 1000 })),
          Policies: opt(list(POLICY_DETAIL, { maxItems: 1000 })),
          ...PAGING,
        }),
        { xmlLimits: DETAILS_LIMITS, maxResponseBytes: DETAILS_BYTES },
      );
      const decode = decoder("GetAccountAuthorizationDetails", r);
      const v = r.value;
      return {
        users: (v.UserDetailList ?? []).map((u) => ({
          path: u.Path,
          userName: u.UserName,
          userId: u.UserId,
          arn: u.Arn,
          createDate: u.CreateDate,
          inlinePolicies: inlineOf(u.UserPolicyList, decode),
          groups: [...(u.GroupList ?? [])],
          attachedPolicies: attachedOf(u.AttachedManagedPolicies),
          permissionsBoundaryArn: u.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
          tags: tagsOf(u.Tags),
        })),
        groups: (v.GroupDetailList ?? []).map((g) => ({
          path: g.Path,
          groupName: g.GroupName,
          groupId: g.GroupId,
          arn: g.Arn,
          createDate: g.CreateDate,
          inlinePolicies: inlineOf(g.GroupPolicyList, decode),
          attachedPolicies: attachedOf(g.AttachedManagedPolicies),
        })),
        roles: (v.RoleDetailList ?? []).map((x) => ({
          path: x.Path,
          roleName: x.RoleName,
          roleId: x.RoleId,
          arn: x.Arn,
          createDate: x.CreateDate,
          assumeRolePolicyDocument: x.AssumeRolePolicyDocument === null ? null : decode(x.AssumeRolePolicyDocument),
          inlinePolicies: inlineOf(x.RolePolicyList, decode),
          attachedPolicies: attachedOf(x.AttachedManagedPolicies),
          permissionsBoundaryArn: x.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
          tags: tagsOf(x.Tags),
          lastUsedDate: x.RoleLastUsed?.LastUsedDate ?? null,
        })),
        policies: (v.Policies ?? []).map((p) => ({
          ...policyOf(p),
          versions: (p.PolicyVersionList ?? []).map((pv: VersionValue) => {
            if (pv.Document === null) throw malformedAnswer(SERVICE, "GetAccountAuthorizationDetails", r);
            return {
              versionId: pv.VersionId,
              isDefaultVersion: pv.IsDefaultVersion,
              document: decode(pv.Document),
              createDate: pv.CreateDate,
            };
          }),
        })),
        next: nextMarker("GetAccountAuthorizationDetails", r, v),
      };
    },

    async generateCredentialReport() {
      const r = await client.call(
        "GenerateCredentialReport",
        {},
        struct({ State: req(str({ pattern: /^(STARTED|INPROGRESS|COMPLETE)$/ })), Description: opt(str()) }),
      );
      return r.value.State as ReportGeneration;
    },

    async getUser(name) {
      const asked = userName(name);
      const r = await client.call("GetUser", { UserName: asked }, struct({ User: req(USER) }));
      const u = r.value.User;
      if (u.UserName !== asked) throw malformedAnswer(SERVICE, "GetUser", r);
      return {
        path: u.Path,
        userName: u.UserName,
        userId: u.UserId,
        arn: u.Arn,
        createDate: u.CreateDate,
        permissionsBoundaryArn: u.PermissionsBoundary?.PermissionsBoundaryArn ?? null,
        tags: tagsOf(u.Tags),
        passwordLastUsed: u.PasswordLastUsed,
      };
    },

    async listUserTags(name, token) {
      const r = await client.call(
        "ListUserTags",
        paged({ UserName: userName(name) }, token),
        struct({ Tags: req(list(TAG, { maxItems: 50 })), ...PAGING }),
      );
      return { items: tagsOf(r.value.Tags), next: nextMarker("ListUserTags", r, r.value) };
    },

    async listAttachedUserPolicies(name, token) {
      const r = await client.call(
        "ListAttachedUserPolicies",
        paged({ UserName: userName(name) }, token),
        struct({ AttachedPolicies: opt(list(ATTACHED, { maxItems: 1000 })), ...PAGING }),
      );
      return {
        items: attachedOf(r.value.AttachedPolicies),
        next: nextMarker("ListAttachedUserPolicies", r, r.value),
      };
    },

    async listAccessKeys(name, token) {
      const asked = userName(name);
      const r = await client.call(
        "ListAccessKeys",
        paged({ UserName: asked }, token),
        struct({ AccessKeyMetadata: req(list(ACCESS_KEY, { maxItems: 1000 })), ...PAGING }),
      );
      // A key of another user is not an answer about this one.
      const items = r.value.AccessKeyMetadata.map((k) => {
        if (k.UserName !== asked) throw malformedAnswer(SERVICE, "ListAccessKeys", r);
        return {
          userName: k.UserName,
          accessKeyId: k.AccessKeyId,
          status: k.Status as AccessKeyStatus,
          createDate: k.CreateDate,
        };
      });
      return { items, next: nextMarker("ListAccessKeys", r, r.value) };
    },

    async getAccessKeyLastUsed(keyId) {
      const r = await client.call(
        "GetAccessKeyLastUsed",
        { AccessKeyId: checkPattern(keyId, ACCESS_KEY_ID, "access key id") },
        struct({
          UserName: req(str({ pattern: USER_NAME })),
          AccessKeyLastUsed: opt(
            struct({
              LastUsedDate: opt(time()),
              ServiceName: opt(str({ pattern: /^([A-Za-z0-9.-]{1,64}|N\/A)$/ })),
              Region: opt(str({ pattern: /^([A-Za-z0-9-]{1,64}|N\/A)$/ })),
            }),
          ),
        }),
      );
      const u = r.value.AccessKeyLastUsed;
      return {
        userName: r.value.UserName,
        lastUsedDate: u?.LastUsedDate ?? null,
        // IAM writes "N/A" for a key never used.
        serviceName: u?.ServiceName === "N/A" ? null : (u?.ServiceName ?? null),
        region: u?.Region === "N/A" ? null : (u?.Region ?? null),
      };
    },

    async listInstanceProfilesForRole(name, token) {
      const r = await client.call(
        "ListInstanceProfilesForRole",
        paged({ RoleName: roleName(name) }, token),
        struct({ InstanceProfiles: req(list(INSTANCE_PROFILE, { maxItems: 1000 })), ...PAGING }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      return {
        items: r.value.InstanceProfiles.map((p) => ({
          instanceProfileName: p.InstanceProfileName,
          instanceProfileId: p.InstanceProfileId,
          arn: p.Arn,
          path: p.Path,
        })),
        next: nextMarker("ListInstanceProfilesForRole", r, r.value),
      };
    },

    async getLoginProfile(name) {
      const asked = userName(name);
      let r: Awaited<ReturnType<typeof readLoginProfile>>;
      try {
        r = await readLoginProfile(asked);
      } catch (e) {
        if (e instanceof AwsError && e.code === "NoSuchEntity" && e.kind !== "throttled") return { state: "absent" };
        throw e;
      }
      const p = r.value.LoginProfile;
      if (p.UserName !== asked) throw malformedAnswer(SERVICE, "GetLoginProfile", r);
      return { state: "present", createDate: p.CreateDate, passwordResetRequired: p.PasswordResetRequired === true };
    },

    async createPolicyVersion(arn, document) {
      const r = await client.call(
        "CreatePolicyVersion",
        { PolicyArn: managedPolicyArn(arn), PolicyDocument: documentIn(document), SetAsDefault: true },
        struct({ PolicyVersion: req(VERSION_SHAPE) }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      return {
        versionId: r.value.PolicyVersion.VersionId,
        isDefaultVersion: r.value.PolicyVersion.IsDefaultVersion,
        createDate: r.value.PolicyVersion.CreateDate,
      };
    },
    deletePolicyVersion: (arn, versionId) =>
      write("DeletePolicyVersion", () => ({
        PolicyArn: managedPolicyArn(arn),
        VersionId: checkPattern(versionId, VERSION_ID, "policy version"),
      })),
    async listPolicyVersions(arn, token = null) {
      const r = await client.call(
        "ListPolicyVersions",
        paged({ PolicyArn: managedPolicyArn(arn) }, token),
        struct({ Versions: req(list(VERSION_SHAPE, { maxItems: 5 })), ...PAGING }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      return {
        items: r.value.Versions.map((v) => ({
          versionId: v.VersionId,
          isDefaultVersion: v.IsDefaultVersion,
          createDate: v.CreateDate,
        })),
        next: nextMarker("ListPolicyVersions", r, r.value),
      };
    },

    attachRolePolicy: (name, arn) =>
      write("AttachRolePolicy", () => ({ RoleName: roleName(name), PolicyArn: managedPolicyArn(arn) })),
    detachRolePolicy: (name, arn) =>
      write("DetachRolePolicy", () => ({ RoleName: roleName(name), PolicyArn: managedPolicyArn(arn) })),
    attachUserPolicy: (name, arn) =>
      write("AttachUserPolicy", () => ({ UserName: userName(name), PolicyArn: managedPolicyArn(arn) })),
    detachUserPolicy: (name, arn) =>
      write("DetachUserPolicy", () => ({ UserName: userName(name), PolicyArn: managedPolicyArn(arn) })),
    putRolePermissionsBoundary: (name, arn) =>
      write("PutRolePermissionsBoundary", () => ({
        RoleName: roleName(name),
        PermissionsBoundary: managedPolicyArn(arn),
      })),
    deleteRolePermissionsBoundary: (name) =>
      write("DeleteRolePermissionsBoundary", () => ({ RoleName: roleName(name) })),
    putUserPermissionsBoundary: (name, arn) =>
      write("PutUserPermissionsBoundary", () => ({
        UserName: userName(name),
        PermissionsBoundary: managedPolicyArn(arn),
      })),
    deleteUserPermissionsBoundary: (name) =>
      write("DeleteUserPermissionsBoundary", () => ({ UserName: userName(name) })),
    tagRole: (name, tags) => write("TagRole", () => ({ RoleName: roleName(name), Tags: tagsIn(tags) })),
    untagRole: (name, keys) => write("UntagRole", () => ({ RoleName: roleName(name), TagKeys: keysIn(keys) })),
    tagUser: (name, tags) => write("TagUser", () => ({ UserName: userName(name), Tags: tagsIn(tags) })),
    untagUser: (name, keys) => write("UntagUser", () => ({ UserName: userName(name), TagKeys: keysIn(keys) })),
    putRolePolicy: (name, policyName, document) =>
      write("PutRolePolicy", () => ({
        RoleName: roleName(name),
        PolicyName: checkPattern(policyName, POLICY_NAME, "policy name"),
        PolicyDocument: documentIn(document),
      })),
    deleteRolePolicy: (name, policyName) =>
      write("DeleteRolePolicy", () => ({
        RoleName: roleName(name),
        PolicyName: checkPattern(policyName, POLICY_NAME, "policy name"),
      })),
    async getUserPolicy(name, policyName) {
      const r = await client.call(
        "GetUserPolicy",
        { UserName: userName(name), PolicyName: checkPattern(policyName, POLICY_NAME, "policy name") },
        struct({ UserName: req(str({ pattern: USER_NAME })), PolicyName: req(Name), PolicyDocument: req(Document) }),
        { xmlLimits: DOCUMENT_LIMITS },
      );
      return { policyName: r.value.PolicyName, document: decoder("GetUserPolicy", r)(r.value.PolicyDocument) };
    },
    putUserPolicy: (name, policyName, document) =>
      write("PutUserPolicy", () => ({
        UserName: userName(name),
        PolicyName: checkPattern(policyName, POLICY_NAME, "policy name"),
        PolicyDocument: documentIn(document),
      })),
    deleteUserPolicy: (name, policyName) =>
      write("DeleteUserPolicy", () => ({
        UserName: userName(name),
        PolicyName: checkPattern(policyName, POLICY_NAME, "policy name"),
      })),
    updateAccessKey: (name, keyId, status) =>
      write("UpdateAccessKey", () => {
        if (status !== "Active" && status !== "Inactive") {
          throw new ProtocolInputError("access key status is Active or Inactive");
        }
        const user = userName(name);
        return { AccessKeyId: checkPattern(keyId, ACCESS_KEY_ID, "access key id"), Status: status, UserName: user };
      }),

    async getCredentialReport() {
      let r: Awaited<ReturnType<typeof readReport>>;
      try {
        r = await readReport();
      } catch (e) {
        if (e instanceof AwsError && Object.hasOwn(REPORT_ABSENT, e.code) && e.kind !== "throttled") {
          return { state: REPORT_ABSENT[e.code] as "not_present" | "expired" | "in_progress" };
        }
        throw e;
      }
      if (r.value.ReportFormat !== "text/csv") throw malformedAnswer(SERVICE, "GetCredentialReport", r);
      return {
        state: "ready",
        content: r.value.Content,
        format: "text/csv",
        generatedTime: r.value.GeneratedTime,
      };
    },
  };

  function readLoginProfile(name: string) {
    return client.call(
      "GetLoginProfile",
      { UserName: name },
      struct({
        LoginProfile: req(
          struct({
            UserName: req(str({ pattern: USER_NAME })),
            CreateDate: req(time()),
            PasswordResetRequired: opt(bool()),
          }),
        ),
      }),
    );
  }

  function readReport() {
    return client.call(
      "GetCredentialReport",
      {},
      struct({
        Content: req(blob({ maxBytes: REPORT_MAX_BYTES })),
        ReportFormat: req(str({ maxLength: 32 })),
        GeneratedTime: req(time()),
      }),
      { xmlLimits: REPORT_LIMITS, maxResponseBytes: REPORT_BYTES },
    );
  }
}
