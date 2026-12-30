import { z } from "zod";
import type { AccountId, EvidenceRecord, Facts, FieldPath, IsoDateTime, KeyedHash } from "../../model/index.js";
import { KeyedHash as KeyedHashSchema } from "../../model/index.js";
import {
  MINOR_KINDS,
  NAMED_KINDS,
  type ResourceKind,
  regionless,
  SPARED_KINDS,
  type SparedKind,
} from "../../normalise/every-resource.js";
import { documentStated, ENTRIES_READ, policyDocumentsStated } from "../../normalise/iam-posture-fields.js";
import { parseConditions, restrictingCondition, summariseConditions } from "../conditions.js";
import {
  actionCovers,
  allActions,
  broadResources,
  coversService as coversAll,
  touchesService as touches,
} from "../shared/glob.js";
import { entryReaches, type PartitionRegion, placeOf, regionsToTry } from "../shared/regions.js";
import type { RuleCtx, SigningApiRef } from "../types.js";
import { IAM_ACTIONS, IAM_ACTIONS_ELSEWHERE } from "./iam-actions.js";

// Shared IAM privilege reading.

// A principal with no recorded use for this long (RoleLastUsed, password, key last-used) is stale.
export const STALE_DAYS = 90;
const DAY_MS = 24 * 3600 * 1000;
const AWS_MANAGED_ARN = /^arn:[a-z-]+:iam::aws:policy\//;
// The administrator policies AWS manages, under any partition, by what each grants.
const ADMIN_ARN = /^arn:aws[a-z-]*:iam::aws:policy\/(AdministratorAccess|IAMFullAccess)$/;
export function adminManagedActions(arn: string | undefined): readonly string[] | undefined {
  const name = ADMIN_ARN.exec(arn ?? "")?.[1];
  return name === undefined ? undefined : name === "AdministratorAccess" ? ["*"] : ["iam:*"];
}

export const PRIVILEGE_TIERS = [
  "admin",
  "funds",
  "privesc",
  "data",
  "scoped",
  "unresolved",
  "unobserved_groups",
] as const;
export type PrivilegeTier = (typeof PRIVILEGE_TIERS)[number];

const PASS_ROLE = "iam:PassRole";
const CREATE_FUNCTION = "lambda:CreateFunction";
const RUN_INSTANCES = "ec2:RunInstances";
const COMBOS = {
  create_policy_version: "iam:CreatePolicyVersion",
  set_default_policy_version: "iam:SetDefaultPolicyVersion",
  attach_user_policy: "iam:AttachUserPolicy",
  put_user_policy: "iam:PutUserPolicy",
  update_assume_role_policy: "iam:UpdateAssumeRolePolicy",
  create_access_key: "iam:CreateAccessKey",
  add_user_to_group: "iam:AddUserToGroup",
  put_role_policy: "iam:PutRolePolicy",
  attach_role_policy: "iam:AttachRolePolicy",
  put_group_policy: "iam:PutGroupPolicy",
  attach_group_policy: "iam:AttachGroupPolicy",
  create_role: "iam:CreateRole",
  create_login_profile: "iam:CreateLoginProfile",
  update_login_profile: "iam:UpdateLoginProfile",
} as const;
const ESCALATION_ACTIONS = [PASS_ROLE, ...Object.values(COMBOS)];
export type ComboKey = keyof typeof COMBOS;
export const COMBO_KEYS = Object.keys(COMBOS) as ComboKey[];
// A batch read returns only the secrets this action is allowed on, so it grants nothing by itself.
const SECRET_READ = "secretsmanager:GetSecretValue";
const S3_GET = "s3:GetObject";
const STS_ASSUME = "sts:AssumeRole";

// What each action is written against. A resource is a hash here: beside a bare `*`, a grant is broad when the
// normaliser says an entry names every one of that kind (normalise/every-resource.ts).
const ACTS_ON: Readonly<Record<string, ResourceKind>> = {
  [PASS_ROLE]: "iam:role",
  [STS_ASSUME]: "iam:role",
  [COMBOS.create_role]: "iam:role",
  [COMBOS.put_role_policy]: "iam:role",
  [COMBOS.attach_role_policy]: "iam:role",
  [COMBOS.update_assume_role_policy]: "iam:role",
  [COMBOS.create_access_key]: "iam:user",
  [COMBOS.put_user_policy]: "iam:user",
  [COMBOS.attach_user_policy]: "iam:user",
  [COMBOS.create_login_profile]: "iam:user",
  [COMBOS.update_login_profile]: "iam:user",
  [COMBOS.add_user_to_group]: "iam:group",
  [COMBOS.put_group_policy]: "iam:group",
  [COMBOS.attach_group_policy]: "iam:group",
  [COMBOS.create_policy_version]: "iam:policy",
  [COMBOS.set_default_policy_version]: "iam:policy",
  [SECRET_READ]: "secretsmanager:secret",
};
// With the actions whose resources only a NotResource says it leaves every one of.
const LEFT_ON: Readonly<Record<string, SparedKind>> = {
  ...ACTS_ON,
  [CREATE_FUNCTION]: "lambda:function",
  [RUN_INSTANCES]: "ec2:instance",
  [S3_GET]: "s3:object",
};
// Writing its own policy raises the holder. A key or a password for itself does not: that is how people manage their own.
const RAISES_ITSELF: Readonly<Record<string, Principal["kind"]>> = {
  [COMBOS.put_role_policy]: "role",
  [COMBOS.attach_role_policy]: "role",
  [COMBOS.put_user_policy]: "user",
  [COMBOS.attach_user_policy]: "user",
};

// What lifts or replaces the holder's own permissions boundary.
const BOUNDARY_WRITES = {
  role: ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"],
  user: ["iam:DeleteUserPermissionsBoundary", "iam:PutUserPermissionsBoundary"],
} as const;

// Funds: kms:Sign moves value with a secp256k1 key directly, kms:PutKeyPolicy by granting Sign to whoever holds it, and
// execute-api:Invoke through an API that signs on the caller's behalf.
const SIGNING_KEY_ACTIONS = ["kms:Sign", "kms:PutKeyPolicy"] as const;
const SIGNING_KEY_USAGE = "SIGN_VERIFY";
const SIGNING_KEY_SPEC = "ECC_SECG_P256K1";
const SIGNING_API_ACTIONS = ["execute-api:Invoke"] as const;
const KEY_FIELDS: readonly FieldPath[] = ["material.KeySpec", "material.KeyUsage"];

// ---- material shapes (normalise/kinds.ts + normalisePolicyDocument) ----

const PrincipalTree = z.looseObject({
  Any: z.boolean().optional(),
  AWS: z.array(z.looseObject({ h: KeyedHashSchema, account: z.string().nullable().optional() })).optional(),
  Service: z.array(z.string()).optional(),
  Federated: z.array(z.looseObject({ h: KeyedHashSchema, kind: z.string().optional() })).optional(),
});
const EveryTree = z.array(
  z.looseObject({
    every_kind: z.enum(SPARED_KINDS),
    every_partition: z.string().optional(),
    every_account: z.string().optional(),
    every_region: z.string().optional(),
  }),
);
const SomeTree = z.array(
  z.looseObject({
    some_kind: z.enum(NAMED_KINDS),
    some_partition: z.string().optional(),
    some_account: z.string().optional(),
    some_region: z.string().optional(),
  }),
);
const SelfTree = z.array(
  z.looseObject({
    self_account: z.string().optional(),
    self_path: z.enum(["any", "root"]).optional().catch(undefined),
  }),
);
const ShapeTree = z.array(z.looseObject({ s3_entry: z.string() }));
const StatementTree = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]),
  incomplete: z.boolean().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  ResourceEvery: EveryTree.optional(),
  ResourceSome: SomeTree.optional().catch(undefined),
  ResourceSelf: SelfTree.optional(),
  ResourceShape: ShapeTree.optional().catch(undefined),
  NotResource: z.array(z.string()).optional(),
  NotResourceEvery: EveryTree.optional(),
  NotResourceSome: SomeTree.optional(),
  NotResourceSelf: SelfTree.optional(),
  Principal: PrincipalTree.optional(),
  Condition: z.array(z.unknown()).optional(),
});
const PolicyTree = z.looseObject({ Version: z.unknown().optional(), Statement: z.array(z.unknown()).default([]) });
// A key policy's AWS principals with the kind normalise/evidence.principalEntry derives from the ARN's shape.
const KeyPolicyPrincipal = z.looseObject({
  Principal: z
    .looseObject({
      Any: z.boolean().optional(),
      AWS: z
        .array(
          z.looseObject({
            h: KeyedHashSchema,
            account: z.string().nullable().optional(),
            kind: z.string().optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});
// A saved list, or null where the record holds something else in its place. The rest of the record is read all the same,
// and null says there is a list nobody read, which an empty one would hide.
export const listOf = <T extends z.ZodType>(entry: T) => z.array(entry).nullable().default([]).catch(null);
const Attachment = z.looseObject({ PolicyArn: z.string().optional(), PolicyArn_h: KeyedHashSchema.optional() });
const Inline = z.looseObject({ PolicyDocument: z.unknown().optional() });
const Boundary = z.looseObject({
  PermissionsBoundaryArn: z.string().optional(),
  PermissionsBoundaryArn_h: KeyedHashSchema.optional(),
});
const PrincipalMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  AttachedManagedPolicies: listOf(Attachment.catch({})),
  // One that cannot be read is still a boundary: it stays, naming no policy, and is unresolved.
  PermissionsBoundary: Boundary.optional().catch({}),
  // roles
  AssumeRolePolicyDocument: z.unknown().optional(),
  RolePolicyList: listOf(Inline.catch({})),
  InstanceProfileList: listOf(z.unknown()),
  // users
  UserPolicyList: listOf(Inline.catch({})),
  GroupList_h: listOf(KeyedHashSchema.nullable().catch(null)),
  MFADevices: listOf(z.unknown()),
  LoginProfile: z.unknown().optional(),
});
const GroupMaterial = z.looseObject({
  GroupName_h: KeyedHashSchema.optional(),
  AttachedManagedPolicies: listOf(Attachment.catch({})),
  GroupPolicyList: listOf(Inline.catch({})),
});
const PolicyMaterial = z.looseObject({
  Arn: z.string().optional(),
  Arn_h: KeyedHashSchema.optional(),
  DefaultVersionId: z.string().optional(),
  PolicyVersionList: z
    .array(
      z.looseObject({
        VersionId: z.string().optional(),
        IsDefaultVersion: z.boolean().optional(),
        Document: z.unknown().optional(),
      }),
    )
    .default([]),
});
const RoleVolatile = z.looseObject({
  RoleLastUsed: z.looseObject({ LastUsedDate: z.string().optional() }).optional(),
});
const UserVolatile = z.looseObject({ PasswordLastUsed: z.string().optional() });
const AccessKeyMaterial = z.looseObject({
  Status: z.enum(["Active", "Inactive", "Expired"]).optional(),
  UserId_h: KeyedHashSchema.optional(),
});
const AccessKeyVolatile = z.looseObject({
  AccessKeyLastUsed: z.looseObject({ LastUsedDate: z.string().optional() }).optional(),
});
const ReportMaterial = z.looseObject({ arn_h: KeyedHashSchema.optional(), password_enabled: z.boolean().optional() });
const ReportVolatile = z.looseObject({
  password_last_used: z.string().optional(),
  access_key_1_last_used_date: z.string().optional(),
  access_key_2_last_used_date: z.string().optional(),
});
const NodegroupMaterial = z.looseObject({ nodeRole_h: KeyedHashSchema.optional() });
const PodIdentityMaterial = z.looseObject({ roleArn_h: KeyedHashSchema.optional() });
const ProfileMaterial = z.looseObject({
  Roles: z.array(z.looseObject({ Arn_h: KeyedHashSchema.optional() })).default([]),
});
const KeyMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  KeyUsage: z.string().optional(),
  KeySpec: z.string().optional(),
  Policy: z.unknown().optional(),
});

// ---- statements ----

// A kind an entry names every one of, in the partition, the account and the Regions it names or in any.
interface Every {
  kind: SparedKind;
  partition?: string;
  account?: string;
  region?: string;
}
const everyOf = (tree: z.infer<typeof EveryTree>): Every[] =>
  tree.map((e) => ({
    kind: e.every_kind,
    ...(e.every_partition === undefined ? {} : { partition: e.every_partition }),
    ...(e.every_account === undefined ? {} : { account: e.every_account }),
    ...(e.every_region === undefined ? {} : { region: e.every_region }),
  }));
// The same of a kind an entry may name some of.
const someOf = (tree: z.infer<typeof SomeTree>): Every[] =>
  tree.map((e) => ({
    kind: e.some_kind,
    ...(e.some_partition === undefined ? {} : { partition: e.some_partition }),
    ...(e.some_account === undefined ? {} : { account: e.some_account }),
    ...(e.some_region === undefined ? {} : { region: e.some_region }),
  }));
// An entry for whichever user is calling: in the account it names or any, at the root or under any path. Where the record
// does not say which, or how the policy reads a variable, it may name a user and may not.
interface Caller {
  account?: string;
  path?: "any" | "root";
}
const VARIABLES = "2012-10-17";
const LITERAL = "2008-10-17";
// A policy that states no version, or the older one, takes `${aws:username}` for those very characters: no user's name.
function callersOf(tree: z.infer<typeof SelfTree>, version: unknown): Caller[] {
  if (version === undefined || version === LITERAL) return [];
  return tree.map((e) => ({
    ...(e.self_account === undefined ? {} : { account: e.self_account }),
    ...(e.self_path === undefined || version !== VARIABLES ? {} : { path: e.self_path }),
  }));
}

// What a NotResource leaves out.
interface Spares {
  entries: readonly string[];
  // The kinds it leaves out every one of; absent where the record does not say.
  every?: readonly Every[];
  // The kinds a pattern in it may name some of.
  some: readonly Every[];
  callingUser: readonly Caller[];
}

export interface Stmt {
  allow: boolean;
  // Action form: patterns granted. NotAction form (notActions !== null): patterns excluded from everything.
  actions: readonly string[];
  notActions: readonly string[] | null;
  targetsAll: boolean;
  // Resource entries as normalised ("*", "wild:<h>", "<h>"); empty for a NotResource or trust statement.
  resources: readonly string[];
  every?: readonly Every[];
  // The kinds a pattern of a grant may name some of; absent where the record does not say.
  some?: readonly Every[];
  // Present on a statement of a NotResource.
  spares?: Spares;
  callingUser?: readonly Caller[];
  // A restricting condition is present; `vacuous` counts the entries that restrict nothing.
  conditioned: boolean;
  requiresMfa?: boolean;
  vacuous: number;
}

function sparesOf(entries: readonly string[], d: z.infer<typeof StatementTree>, version: unknown): Spares {
  return {
    entries,
    ...(d.NotResourceEvery === undefined ? {} : { every: everyOf(d.NotResourceEvery) }),
    some: someOf(d.NotResourceSome ?? []),
    callingUser: callersOf(d.NotResourceSelf ?? [], version),
  };
}

// A grant of a record stored before the normaliser said what an entry names. A short ARN is there by the hash of what was
// written, and so is the variable for the caller's name. An entry that is no resource known here is taken for either: for
// the pattern AWS completes the ARN to, and for one that may name the user who calls. What is known of an entry is that a
// record has that ARN, or that it is one of S3. A policy of the older version reads no variable; one that states none may
// have lost it.
function asSaved(s: Stmt, d: z.infer<typeof StatementTree>, version: unknown, known: () => ReadonlySet<string>): Stmt {
  if (!s.allow || s.resources.length === 0) return s;
  const buckets = new Set(d.ResourceShape?.map((shape) => shape.s3_entry));
  const unread = new Set(s.resources.filter((r) => r !== "*" && !buckets.has(r) && !known().has(r)));
  if (unread.size === 0) return s;
  return {
    ...s,
    resources: s.resources.map((r) => (unread.has(r) && !r.startsWith("wild:") ? `wild:${r}` : r)),
    ...(s.callingUser === undefined && version !== LITERAL ? { callingUser: [{}] } : {}),
  };
}

function statementOf(raw: unknown, version: unknown, known?: () => ReadonlySet<string>): Stmt | null {
  const st = StatementTree.safeParse(raw);
  if (!st.success) return null;
  const d = st.data;
  if (d.Effect === "Deny" && d.incomplete) return null;
  if (d.Action !== undefined && d.NotAction !== undefined) return null;
  if (d.Resource !== undefined && d.NotResource !== undefined) return null;
  const notForm = d.NotAction !== undefined;
  const actions = d.Action ?? [];
  if ((d.NotAction ?? actions).length === 0) return null;
  const conditions = parseConditions(d.Condition);
  const restricting = conditions.filter(restrictingCondition);
  const s: Stmt = {
    allow: d.Effect === "Allow",
    actions,
    notActions: notForm ? (d.NotAction ?? []) : null,
    targetsAll: broadResources(d),
    resources: d.Resource ?? [],
    ...(d.ResourceEvery === undefined ? {} : { every: everyOf(d.ResourceEvery) }),
    ...(d.ResourceSome === undefined ? {} : { some: someOf(d.ResourceSome) }),
    ...(d.NotResource === undefined ? {} : { spares: sparesOf(d.NotResource, d, version) }),
    ...(d.ResourceSelf === undefined ? {} : { callingUser: callersOf(d.ResourceSelf, version) }),
    // A condition that fails to narrow an Allow still cannot prove that a Deny always applies.
    conditioned: d.Effect === "Deny" ? d.Condition !== undefined : restricting.length > 0,
    requiresMfa: restricting.some(
      (c) =>
        (c.key.toLowerCase() === "aws:multifactorauthpresent" &&
          c.op === "Bool" &&
          c.values.every((v) => v === true || v === "true")) ||
        (c.key.toLowerCase() === "aws:multifactorauthage" && c.op.startsWith("Numeric")),
    ),
    vacuous: conditions.length - restricting.length,
  };
  return known === undefined ? s : asSaved(s, d, version, known);
}

// IAM accepts no principal in an identity policy, so a Deny that names one proves nothing is denied. An Allow that does
// still counts as the grant it may be.
const NamesNoPrincipal = z.looseObject({ Principal: z.undefined().optional(), NotPrincipal: z.undefined().optional() });

// The statements of an identity policy or a permissions boundary. A key policy is read by keyPolicyStatementsOf. The ARNs
// known are given where the record was stored before the normaliser said what an entry names.
export function statementsOf(tree: unknown, known?: () => ReadonlySet<string>): Stmt[] {
  const parsed = PolicyTree.safeParse(tree);
  if (!parsed.success) return [];
  const out: Stmt[] = [];
  for (const raw of parsed.data.Statement) {
    const s = statementOf(raw, parsed.data.Version, known);
    if (s !== null && (s.allow || NamesNoPrincipal.safeParse(raw).success)) out.push(s);
  }
  return out;
}

export interface KeyPolicyStmt {
  stmt: Stmt;
  any: boolean;
  aws: readonly { h: KeyedHash; account: string | null; kind: string | undefined }[];
}

// null when the material is not a policy tree: a key policy that cannot be read gates nothing, like an unread one.
export function keyPolicyStatementsOf(tree: unknown): KeyPolicyStmt[] | null {
  const parsed = PolicyTree.safeParse(tree);
  if (!parsed.success) return null;
  const out: KeyPolicyStmt[] = [];
  for (const raw of parsed.data.Statement) {
    const stmt = statementOf(raw, parsed.data.Version);
    const principal = KeyPolicyPrincipal.safeParse(raw);
    if (stmt === null || !principal.success) continue;
    const p = principal.data.Principal;
    out.push({
      stmt,
      any: p?.Any === true,
      aws: (p?.AWS ?? []).map((a) => ({ h: a.h, account: a.account ?? null, kind: a.kind })),
    });
  }
  return out;
}

// IAM actions are case-insensitive. Match service globs separately when the clause needs a whole service.
function covers(patterns: readonly string[], action: string): boolean {
  return patterns.some((p) => actionCovers(p, action));
}
function coversService(patterns: readonly string[], service: string): boolean {
  return patterns.some((p) => coversAll(p, service));
}
function touchesService(patterns: readonly string[], service: string): boolean {
  return patterns.some((p) => touches(p, service));
}

// Admin-shaped statements belong to the admin clauses; the specific clauses read what is left.
export function isWildcardAdmin(s: Stmt): boolean {
  return s.allow && !s.conditioned && s.targetsAll && s.notActions === null && s.actions.some(allActions);
}
export function isNotActionAdmin(s: Stmt): boolean {
  return s.allow && !s.conditioned && s.targetsAll && s.notActions !== null && !touchesService(s.notActions, "iam");
}
function isSpecific(s: Stmt): boolean {
  return s.allow && !s.conditioned && s.targetsAll && !isWildcardAdmin(s) && !isNotActionAdmin(s);
}
// A grant that names its resources, which may still be every one of a kind or the holder itself.
const partial = (s: Stmt): boolean => s.allow && !s.conditioned && !s.targetsAll;
export function allows(s: Stmt, action: string): boolean {
  return s.notActions === null ? covers(s.actions, action) : !covers(s.notActions, action);
}
// Whether a grant allows every action on a key, or all but some of them: one that leaves out an action on no key allows
// every one.
function allowsKeys(s: Stmt): boolean {
  return s.notActions === null ? coversService(s.actions, "kms") : KEY_ACTIONS.some((a) => allows(s, a));
}
function allowsAll(s: Stmt, service: string): boolean {
  return s.notActions === null ? coversService(s.actions, service) : !touchesService(s.notActions, service);
}
// NotResource is broad for an Allow, but a Deny must cover every resource to cancel a grant here.
function explicitDeny(s: Stmt): boolean {
  return !s.allow && !s.conditioned && s.resources.includes("*");
}
const MINOR: ReadonlySet<SparedKind> = new Set(MINOR_KINDS);
// With the lesser kinds of IAM: every one the service has here.
const allKindsOf = (service: string): SparedKind[] => SPARED_KINDS.filter((kind) => kind.startsWith(`${service}:`));
const kindsOf = (service: string): SparedKind[] => allKindsOf(service).filter((kind) => !MINOR.has(kind));
// The services whose every action on a resource is on the one kind they have here.
const ONE_KIND: ReadonlySet<string> = new Set(["kms", "secretsmanager"]);
// Whether a Deny is of an action on a kind. Of a service with others, only the whole of it and the actions known here
// are taken to be.
function deniesOn(s: Stmt, kind: SparedKind, service: string): boolean {
  if (service === "iam") return IAM_ACTIONS.get(kind)?.some((action) => allows(s, action)) === true;
  return (
    ONE_KIND.has(service) ||
    s.notActions !== null ||
    coversService(s.actions, service) ||
    Object.keys(LEFT_ON).some((action) => LEFT_ON[action] === kind && allows(s, action))
  );
}
// Whether a Deny takes some of a service: some action on everything, or on every resource of a kind the action is for.
// The lesser kinds of IAM count like the rest. An action on no resource is asked for on `*`, which no ARN matches: a
// NotResource never leaves it out, and one that leaves out every role, user, group and policy still leaves an
// administrator where that is all it takes.
function restrictsService(s: Stmt, service: string, account: AccountId): boolean {
  if (s.allow || s.conditioned) return false;
  if (!(s.notActions === null ? touchesService(s.actions, service) : !coversService(s.notActions, service)))
    return false;
  if (s.resources.includes("*")) return true;
  const takes = (kind: SparedKind): boolean => placesOf(kind, true, [s]).every((at) => covering(s, kind, at, account));
  if (allKindsOf(service).some((kind) => deniesOn(s, kind, service) && takes(kind))) return true;
  return (
    service === "iam" &&
    s.spares !== undefined &&
    IAM_ACTIONS_ELSEWHERE.some((action) => allows(s, action)) &&
    kindsOf(service).some(takes)
  );
}
function adminGrant(s: Stmt): boolean {
  return s.allow && !s.conditioned && s.targetsAll && allowsAll(s, "iam");
}
// Whether the grants are together on every kind of resource the service has, past what a NotResource leaves out. One
// that leaves out a lesser kind of IAM is the same as one on everything beside a Deny on that kind.
function onWhole(grants: readonly Stmt[], service: string, account: AccountId): boolean {
  return (
    grants.length > 0 &&
    allKindsOf(service).every((kind) =>
      placesOf(kind, true, grants).some((at) => grants.some((s) => covering(s, kind, at, account))),
    )
  );
}
export function grantsFullAdmin(statements: readonly Stmt[], account: AccountId): boolean {
  return (
    onWhole(statements.filter(adminGrant), "iam", account) &&
    !statements.some((s) => restrictsService(s, "iam", account))
  );
}

// A new user's privilege chain still matters when only part of IAM is available.
export function grantsAdmin(statements: readonly Stmt[], account: AccountId): boolean {
  const on = (s: Stmt, action: string): boolean =>
    !s.conditioned && allows(s, action) && covering(s, ACTS_ON[action] as ResourceKind, HERE, account);
  return (
    grantsFullAdmin(statements, account) ||
    ESCALATION_ACTIONS.some(
      (action) =>
        statements.some((s) => s.allow && s.targetsAll && on(s, action)) &&
        !statements.some((s) => !s.allow && on(s, action)),
    )
  );
}

// A conditioned boundary Allow still permits the action in some contexts.
export function permits(stmts: readonly Stmt[], action: string): boolean {
  return (
    stmts.some((s) => s.allow && s.targetsAll && allows(s, action)) &&
    !stmts.some((s) => explicitDeny(s) && allows(s, action))
  );
}
function permitsAll(stmts: readonly Stmt[], service: string, account: AccountId): boolean {
  const grants = stmts.filter((s) => s.allow && s.targetsAll && allowsAll(s, service));
  return onWhole(grants, service, account) && !stmts.some((s) => restrictsService(s, service, account));
}
function grantsAny(s: Stmt, actions: readonly string[]): boolean {
  return s.allow && !s.conditioned && actions.some((a) => allows(s, a));
}

// ---- documents and principals ----

export type Origin = "inline" | "customer" | "aws" | "key_policy";

export interface Doc {
  origin: Origin;
  // The record the document lives on and the fields to cite there; a by_arn document cites the attachment list, a
  // key_policy document the key's spec, usage and policy.
  record: EvidenceRecord;
  fields: FieldPath[];
  statements: readonly Stmt[];
  tree?: unknown;
  by_arn: boolean;
  attachmentField?: FieldPath;
  // Funds tier only: the signing keys an IAM grant reaches, with the fields that make each one a signing key.
  joins?: readonly { record: EvidenceRecord; fields: readonly FieldPath[] }[];
  // The group a user holds this document through, with the fields that make the join: the keyed name a membership
  // matches and, for an attached document, the attachment list. Absent on a grant the principal holds itself.
  via?: { record: EvidenceRecord; fields: readonly FieldPath[] };
}

interface SigningKey {
  record: EvidenceRecord;
  one: Named;
  account: AccountId;
  // Accounts whose IAM grants the key policy lets decide; null when the policy was not read (the key's own account, as
  // the default key policy has it).
  delegates: ReadonlySet<string> | null;
}

export interface IamIndex {
  policyByArn: Map<string, EvidenceRecord>;
  policyByArnH: Map<KeyedHash, EvidenceRecord>;
  scopedPolicies: Map<string, EvidenceRecord>;
  // iam.group records by account and keyed group name: the same keying a user's GroupList_h carries, and a group name
  // is unique in its account only.
  groupByName: Map<string, EvidenceRecord>;
  duplicateGroups: Set<string>;
  keysByUser: Map<KeyedHash, EvidenceRecord[]>;
  reportByArnH: Map<KeyedHash, EvidenceRecord>;
  nodegroupsByRole: Map<KeyedHash, EvidenceRecord[]>;
  podIdentitiesByRole: Map<KeyedHash, EvidenceRecord[]>;
  // iam.instance_profile records by the keyed ARN of each role they carry.
  profilesByRole: Map<KeyedHash, EvidenceRecord[]>;
  eksObserved: Map<AccountId, boolean>;
  // Funds tier: secp256k1 SIGN_VERIFY keys in eid order; the key policies naming a principal, by the principal's ARN
  // hash; the listed signing APIs as policy resource entries, and the accounts that host them.
  signingKeys: SigningKey[];
  keyPolicyGrants: Map<KeyedHash, Doc[]>;
  signingApis: Set<string>;
  signingApiAccounts: Set<AccountId>;
  // The ARN hash of every record of the snapshot and every listed signing API, collected when a record of an earlier
  // version is first read.
  knownArns: () => ReadonlySet<string>;
}

const USABLE: ReadonlySet<string> = new Set(["OK", "PARTIAL", "SUSPECT_ZERO"]);

function groupKey(account: AccountId, nameH: KeyedHash): string {
  return `${account}|${nameH}`;
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list === undefined) map.set(key, [value]);
  else list.push(value);
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// The accounts a key policy hands the decision to: an Allow on a funds action to an account root or bare account id,
// and the key's own account for a Principal * statement. Conditions are not read here: they narrow who in that account
// passes, never whether IAM decides.
function delegatesOf(policy: readonly KeyPolicyStmt[], own: AccountId): Set<string> {
  const out = new Set<string>();
  for (const s of policy) {
    if (!s.stmt.allow || !SIGNING_KEY_ACTIONS.some((a) => allows(s.stmt, a))) continue;
    if (s.any) out.add(own);
    for (const a of s.aws) {
      if ((a.kind === "root" || a.kind === "account") && a.account !== null) out.add(a.account);
    }
  }
  return out;
}

function indexSigningKeys(ctx: RuleCtx, index: IamIndex): void {
  for (const r of [...ctx.snapshot.byKind("kms.key")].sort(byEid)) {
    const m = KeyMaterial.safeParse(r.material);
    if (!m.success || m.data.KeyUsage !== SIGNING_KEY_USAGE || m.data.KeySpec !== SIGNING_KEY_SPEC) continue;
    const account = r.source.account;
    const policy = m.data.Policy === undefined ? null : keyPolicyStatementsOf(m.data.Policy);
    const one: Named = { kind: "kms:key", h: m.data.Arn_h, account, in: placeOf(r.source.region) };
    const delegates = policy === null ? null : delegatesOf(policy, account);
    const key: SigningKey = { record: r, one, account, delegates };
    index.signingKeys.push(key);
    if (policy === null) continue;
    // A key policy that names a role or user grants on its own. Root and account entries are delegation, above.
    const named = new Set<KeyedHash>();
    for (const s of policy) {
      if (!grantsAny(s.stmt, SIGNING_KEY_ACTIONS)) continue;
      for (const a of s.aws) if (a.kind !== "root" && a.kind !== "account") named.add(a.h);
    }
    if (named.size === 0) continue;
    const doc: Doc = {
      origin: "key_policy",
      record: r,
      fields: [...KEY_FIELDS, "material.Policy"],
      statements: policy.map((s) => s.stmt),
      by_arn: false,
    };
    for (const principalH of named) push(index.keyPolicyGrants, principalH, doc);
  }
}

function arnsOf(records: readonly EvidenceRecord[]): Set<string> {
  const out = new Set<string>();
  for (const r of records)
    for (const h of [r.material.Arn_h, r.resource.stable_id_h]) if (typeof h === "string") out.add(h);
  return out;
}
const heldStatements = (record: EvidenceRecord, tree: unknown, index: IamIndex): Stmt[] =>
  statementsOf(tree, record.volatile[ENTRIES_READ] === true ? undefined : index.knownArns);

export function buildIamIndex(ctx: RuleCtx): IamIndex {
  let arns: ReadonlySet<string> | undefined;
  const index: IamIndex = {
    policyByArn: new Map(),
    policyByArnH: new Map(),
    scopedPolicies: new Map(),
    groupByName: new Map(),
    duplicateGroups: new Set(),
    keysByUser: new Map(),
    reportByArnH: new Map(),
    nodegroupsByRole: new Map(),
    podIdentitiesByRole: new Map(),
    profilesByRole: new Map(),
    eksObserved: new Map(),
    signingKeys: [],
    keyPolicyGrants: new Map(),
    signingApis: new Set(),
    signingApiAccounts: new Set(),
    knownArns: () => {
      arns ??= new Set([...arnsOf(ctx.snapshot.evidence), ...index.signingApis]);
      return arns;
    },
  };
  for (const r of ctx.snapshot.byKind("iam.policy")) {
    const m = PolicyMaterial.safeParse(r.material);
    if (!m.success) continue;
    if (m.data.Arn !== undefined) {
      index.policyByArn.set(m.data.Arn, r);
      index.scopedPolicies.set(groupKey(r.source.account, m.data.Arn), r);
    }
    if (m.data.Arn_h !== undefined) {
      index.policyByArnH.set(m.data.Arn_h, r);
      index.scopedPolicies.set(groupKey(r.source.account, m.data.Arn_h), r);
    }
  }
  for (const r of ctx.snapshot.byKind("iam.group")) {
    // I9: a group record from a scope without a usable receipt reads as a group nobody read.
    const status = ctx.coverage.needStatus("iam.group", { account: r.source.account, region: r.source.region });
    if (!USABLE.has(status)) continue;
    const m = GroupMaterial.safeParse(r.material);
    if (m.success && m.data.GroupName_h !== undefined) {
      const key = groupKey(r.source.account, m.data.GroupName_h);
      if (index.groupByName.has(key)) index.duplicateGroups.add(key);
      index.groupByName.set(key, r);
    }
  }
  for (const r of ctx.snapshot.byKind("iam.access_key")) {
    const m = AccessKeyMaterial.safeParse(r.material);
    if (m.success && m.data.UserId_h !== undefined) push(index.keysByUser, m.data.UserId_h, r);
  }
  for (const r of ctx.snapshot.byKind("iam.credential_report")) {
    const m = ReportMaterial.safeParse(r.material);
    if (m.success && m.data.arn_h !== undefined) index.reportByArnH.set(m.data.arn_h, r);
  }
  for (const r of ctx.snapshot.byKind("eks.nodegroup")) {
    const m = NodegroupMaterial.safeParse(r.material);
    if (m.success && m.data.nodeRole_h !== undefined) push(index.nodegroupsByRole, m.data.nodeRole_h, r);
  }
  for (const r of ctx.snapshot.byKind("eks.pod_identity_assoc")) {
    const m = PodIdentityMaterial.safeParse(r.material);
    if (m.success && m.data.roleArn_h !== undefined) push(index.podIdentitiesByRole, m.data.roleArn_h, r);
  }
  for (const r of ctx.snapshot.byKind("iam.instance_profile")) {
    const m = ProfileMaterial.safeParse(r.material);
    if (!m.success) continue;
    for (const role of m.data.Roles) if (role.Arn_h !== undefined) push(index.profilesByRole, role.Arn_h, r);
  }
  for (const r of ctx.coverage.receiptsFor("eks")) {
    const prev = index.eksObserved.get(r.account);
    index.eksObserved.set(r.account, (prev ?? true) && r.status === "OK");
  }
  indexSigningKeys(ctx, index);
  for (const api of ctx.policy.signing_apis_h) {
    index.signingApis.add(api.h);
    index.signingApiAccounts.add(api.account);
  }
  return index;
}

// policy.assets.signing_apis → PolicyView.signing_apis_h; run/analyse.ts passes the normaliser's resource keying, so an
// entry and a statement naming the same resource agree.
export function signingApiRefs(
  entries: readonly string[],
  resourceEntry: (resource: string) => string,
): SigningApiRef[] {
  return entries.flatMap((entry) => {
    const account = entry.split(":")[4] ?? "";
    const forms = entry.includes("/") ? [entry] : [entry, `${entry}/*`, `${entry}/*/*`, `${entry}/*/*/*`];
    return forms.map((form) => ({ h: resourceEntry(form), account }));
  });
}

// The default version's document of an iam.policy record, with the fields that pin it.
export function defaultDocument(record: EvidenceRecord, strict = false): { tree: unknown; fields: FieldPath[] } | null {
  const m = PolicyMaterial.safeParse(record.material);
  if (!m.success) return null;
  const versions = m.data.PolicyVersionList;
  let i = versions.findIndex((v) => v.IsDefaultVersion === true);
  if (i < 0 && m.data.DefaultVersionId !== undefined)
    i = versions.findIndex((v) => v.VersionId === m.data.DefaultVersionId);
  if (strict) {
    const marked = versions.filter((v) => v.IsDefaultVersion === true);
    if (
      marked.length > 1 ||
      versions[i]?.VersionId === undefined ||
      versions.filter((v) => v.VersionId === versions[i]?.VersionId).length !== 1 ||
      (m.data.DefaultVersionId !== undefined && versions[i]?.VersionId !== m.data.DefaultVersionId) ||
      versions[i]?.IsDefaultVersion === false
    )
      return null;
  } else if (i < 0 && versions.length === 1) i = 0;
  const tree = versions[i]?.Document;
  if (i < 0 || tree === undefined) return null;
  return {
    tree,
    fields: [
      `material.PolicyVersionList[${i}].Document`,
      "material.DefaultVersionId",
      ...(strict
        ? [`material.PolicyVersionList[${i}].VersionId`, `material.PolicyVersionList[${i}].IsDefaultVersion`]
        : []),
    ],
  };
}

export type Shape = "service" | "human" | "unknown";
export type LastUse = "recent" | "stale" | "never" | "new" | "unknown";

export interface Principal {
  kind: "user" | "role";
  record: EvidenceRecord;
  docs: Doc[];
  // Attachments whose document is not in the snapshot, and policy lists that were saved as something else.
  unresolved: number;
  // Users: memberships whose iam.group record this run does not hold, so what they grant is unread.
  groupsUnobserved: number;
  // Something else on the principal, its groups or its policies was not read whole, so nothing shows it can do little.
  unread: boolean;
  boundary: "none" | "unresolved" | "resolved";
  boundaryStatements: readonly Stmt[];
  boundaryRecord?: EvidenceRecord;
  shape: Shape;
  lastUse: LastUse;
  lastUsedDays?: number;
  conditioned: number;
  vacuous: number;
  // Static facts every finding of the principal carries.
  facts: Facts;
  // Principal-record fields every finding cites, and joined records (workload joins, active keys) with theirs.
  fields: FieldPath[];
  joins: { record: EvidenceRecord; fields: FieldPath[] }[];
}

function daysBetween(now: IsoDateTime, then: string): number | null {
  const t = Date.parse(then);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((Date.parse(now) - t) / DAY_MS));
}

function classifyUse(
  now: IsoDateTime,
  lastUsed: readonly string[],
  created: string | undefined,
): Pick<Principal, "lastUse" | "lastUsedDays"> {
  const days = lastUsed.map((d) => daysBetween(now, d)).filter((d): d is number => d !== null);
  if (days.length > 0) {
    const latest = Math.min(...days);
    return { lastUse: latest >= STALE_DAYS ? "stale" : "recent", lastUsedDays: latest };
  }
  const age = created === undefined ? null : daysBetween(now, created);
  if (age === null) return { lastUse: "unknown" };
  return { lastUse: age >= STALE_DAYS ? "never" : "new" };
}

function resolveAttachments(
  principal: EvidenceRecord,
  attachments: readonly z.infer<typeof Attachment>[] | null,
  index: IamIndex,
): { docs: Doc[]; unresolved: number } {
  if (attachments === null) return { docs: [], unresolved: 1 };
  const docs: Doc[] = [];
  let unresolved = 0;
  for (const [i, a] of attachments.entries()) {
    const literal = a.PolicyArn;
    const record =
      literal !== undefined
        ? (index.scopedPolicies.get(groupKey(principal.source.account, literal)) ?? index.policyByArn.get(literal))
        : a.PolicyArn_h !== undefined
          ? (index.scopedPolicies.get(groupKey(principal.source.account, a.PolicyArn_h)) ??
            index.policyByArnH.get(a.PolicyArn_h))
          : undefined;
    const origin: Origin = literal !== undefined && AWS_MANAGED_ARN.test(literal) ? "aws" : "customer";
    const found = record === undefined ? null : defaultDocument(record);
    if (record !== undefined && found !== null) {
      docs.push({
        origin,
        record,
        attachmentField: `material.AttachedManagedPolicies[${i}].${literal === undefined ? "PolicyArn_h" : "PolicyArn"}`,
        fields: found.fields,
        statements: heldStatements(record, found.tree, index),
        tree: found.tree,
        by_arn: false,
      });
      continue;
    }
    const byArn = adminManagedActions(literal);
    if (byArn !== undefined) {
      const stmt: Stmt = {
        allow: true,
        actions: byArn,
        notActions: null,
        targetsAll: true,
        resources: ["*"],
        conditioned: false,
        vacuous: 0,
      };
      docs.push({
        origin: "aws",
        record: principal,
        fields: ["material.AttachedManagedPolicies"],
        statements: [stmt],
        by_arn: true,
      });
      continue;
    }
    unresolved += 1;
  }
  return { docs, unresolved };
}

function inlineDocs(
  record: EvidenceRecord,
  list: readonly z.infer<typeof Inline>[] | null,
  key: string,
  index: IamIndex,
): { docs: Doc[]; unresolved: number } {
  if (list === null) return { docs: [], unresolved: 1 };
  const docs: Doc[] = [];
  list.forEach((entry, i) => {
    if (entry.PolicyDocument === undefined) return;
    docs.push({
      origin: "inline",
      record,
      fields: [`material.${key}[${i}].PolicyDocument`],
      statements: heldStatements(record, entry.PolicyDocument, index),
      tree: entry.PolicyDocument,
      by_arn: false,
    });
  });
  return { docs, unresolved: 0 };
}

const inlineUnread = (list: readonly z.infer<typeof Inline>[] | null): boolean =>
  list?.some((entry) => entry.PolicyDocument === undefined) === true;

// The normaliser said this part of the record is not whole. A record without the mark at all says nothing.
const marked = (record: EvidenceRecord, mark: string): boolean =>
  record.volatile[mark] !== undefined && record.volatile[mark] !== true;
const USER_MARKS = ["BoundaryAttachmentComplete", "PolicyInventoryComplete", "GroupMembershipComplete"] as const;
// What a list entry must hold to be a device or a profile: one that could not be read is kept as null.
const Device = z.looseObject({ SerialNumber_h: KeyedHashSchema });
const HeldProfile = z.looseObject({ Arn_h: KeyedHashSchema });
const holdsOne = (list: readonly unknown[] | null, entry: z.ZodType): boolean =>
  list?.some((held) => entry.safeParse(held).success) === true;

// Whether a policy the principal holds, or the boundary that caps it, was not read whole. A policy known by its ARN
// alone still grants what its name says, and nobody has read its document. The attachments and memberships that name
// nothing known are counted apart.
function grantsUnread(
  inline: readonly z.infer<typeof Inline>[] | null,
  docs: readonly Doc[],
  boundary: Pick<Principal, "boundary" | "boundaryRecord">,
): boolean {
  return (
    inlineUnread(inline) ||
    boundary.boundary === "unresolved" ||
    (boundary.boundaryRecord !== undefined && !recordReadWhole(boundary.boundaryRecord)) ||
    docs.some(
      (d) =>
        d.by_arn || (d.record.kind === "iam.policy" ? !recordReadWhole(d.record) : !documentStated(d.tree, "identity")),
    )
  );
}

const userUnread = (record: EvidenceRecord, devices: readonly unknown[] | null): boolean =>
  USER_MARKS.some((mark) => marked(record, mark)) ||
  devices?.every((device) => Device.safeParse(device).success) !== true;

// What a user holds through its groups: every readable group's inline and attached documents, each marked with the
// group, and the memberships no iam.group record answers for.
function groupGrants(
  user: EvidenceRecord,
  memberships: readonly (KeyedHash | null)[] | null,
  index: IamIndex,
): { docs: Doc[]; unresolved: number; unobserved: number; unread: boolean } {
  if (memberships === null) return { docs: [], unresolved: 0, unobserved: 1, unread: false };
  const docs: Doc[] = [];
  let unresolved = 0;
  let unobserved = 0;
  let unread = false;
  for (const nameH of memberships) {
    const group = nameH === null ? undefined : index.groupByName.get(groupKey(user.source.account, nameH));
    const m = group === undefined ? undefined : GroupMaterial.safeParse(group.material);
    if (group === undefined || m === undefined || !m.success) {
      unobserved += 1;
      continue;
    }
    const inline = inlineDocs(group, m.data.GroupPolicyList, "GroupPolicyList", index);
    for (const d of inline.docs) {
      docs.push({ ...d, via: { record: group, fields: ["material.GroupName_h"] } });
    }
    const attached = resolveAttachments(group, m.data.AttachedManagedPolicies, index);
    for (const d of attached.docs) {
      docs.push({ ...d, via: { record: group, fields: ["material.AttachedManagedPolicies", "material.GroupName_h"] } });
    }
    unresolved += inline.unresolved + attached.unresolved;
    unread ||= marked(group, "PolicyInventoryComplete") || inlineUnread(m.data.GroupPolicyList);
  }
  return { docs, unresolved, unobserved, unread };
}

function resolveBoundary(
  boundary: z.infer<typeof Boundary> | undefined,
  index: IamIndex,
  account: AccountId,
): Pick<Principal, "boundary" | "boundaryStatements" | "boundaryRecord"> {
  if (boundary === undefined) return { boundary: "none", boundaryStatements: [] };
  const record =
    boundary.PermissionsBoundaryArn !== undefined
      ? (index.scopedPolicies.get(groupKey(account, boundary.PermissionsBoundaryArn)) ??
        index.policyByArn.get(boundary.PermissionsBoundaryArn))
      : boundary.PermissionsBoundaryArn_h !== undefined
        ? (index.scopedPolicies.get(groupKey(account, boundary.PermissionsBoundaryArn_h)) ??
          index.policyByArnH.get(boundary.PermissionsBoundaryArn_h))
        : undefined;
  const found = record === undefined ? null : defaultDocument(record);
  if (record === undefined || found === null) return { boundary: "unresolved", boundaryStatements: [] };
  return {
    boundary: "resolved",
    boundaryStatements: heldStatements(record, found.tree, index),
    boundaryRecord: record,
  };
}

function trustFacts(
  tree: unknown,
  own: AccountId,
): { service: boolean; oidc: boolean; human: boolean; external: boolean } {
  const out = { service: false, oidc: false, human: false, external: false };
  const parsed = PolicyTree.safeParse(tree);
  if (!parsed.success) return out;
  for (const raw of parsed.data.Statement) {
    const st = StatementTree.safeParse(raw);
    if (!st.success || st.data.Effect !== "Allow" || st.data.Principal === undefined) continue;
    const p = st.data.Principal;
    if ((p.Service?.length ?? 0) > 0) out.service = true;
    for (const f of p.Federated ?? []) {
      if (f.kind === "oidc") out.oidc = true;
      else out.human = true;
    }
    if (p.Any === true) out.external = true;
    for (const a of p.AWS ?? []) {
      out.human = true;
      if (a.account !== undefined && a.account !== null && a.account !== own) out.external = true;
    }
  }
  return out;
}

export function principalOf(ctx: RuleCtx, index: IamIndex, record: EvidenceRecord): Principal | null {
  const m = PrincipalMaterial.safeParse(record.material);
  if (!m.success) return null;
  const kind = record.kind === "iam.role" ? "role" : "user";
  const inlineList = kind === "role" ? m.data.RolePolicyList : m.data.UserPolicyList;
  const inlineKey = kind === "role" ? "RolePolicyList" : "UserPolicyList";
  const inline = inlineDocs(record, inlineList, inlineKey, index);
  const docs: Doc[] = [...inline.docs];
  const attached = resolveAttachments(record, m.data.AttachedManagedPolicies, index);
  docs.push(...attached.docs);
  const inherited = kind === "user" ? groupGrants(record, m.data.GroupList_h, index) : null;
  if (inherited !== null) docs.push(...inherited.docs);
  const boundary = resolveBoundary(m.data.PermissionsBoundary, index, record.source.account);
  const fields: FieldPath[] = [];
  if (attached.docs.length > 0) fields.push("material.AttachedManagedPolicies");
  if (m.data.PermissionsBoundary !== undefined) fields.push("material.PermissionsBoundary");
  const joins: Principal["joins"] = [];
  const facts: Facts = {};
  const account = record.source.account;
  let shape: Shape;
  let use: Pick<Principal, "lastUse" | "lastUsedDays">;

  if (kind === "role") {
    const arnH = m.data.Arn_h;
    const t = trustFacts(m.data.AssumeRolePolicyDocument, account);
    const nodegroups = arnH === undefined ? [] : (index.nodegroupsByRole.get(arnH) ?? []);
    const podIdentities = arnH === undefined ? [] : (index.podIdentitiesByRole.get(arnH) ?? []);
    // A role record that lists no profile may be one the tick read (GetRole names none): a profile record naming the
    // role says so, and is cited.
    const listed = holdsOne(m.data.InstanceProfileList, HeldProfile);
    const profiles = listed || arnH === undefined ? [] : (index.profilesByRole.get(arnH) ?? []);
    const instanceProfile = listed || profiles.length > 0;
    for (const r of profiles) joins.push({ record: r, fields: ["material.Roles"] });
    for (const r of nodegroups) joins.push({ record: r, fields: ["material.nodeRole_h"] });
    for (const r of podIdentities) joins.push({ record: r, fields: ["material.roleArn_h"] });
    fields.push("material.AssumeRolePolicyDocument");
    if (listed) fields.push("material.InstanceProfileList");
    shape =
      t.service || t.oidc || instanceProfile || nodegroups.length > 0 || podIdentities.length > 0
        ? "service"
        : t.human
          ? "human"
          : "unknown";
    const v = RoleVolatile.safeParse(record.volatile);
    const last = v.success ? v.data.RoleLastUsed?.LastUsedDate : undefined;
    use = classifyUse(ctx.clock.now, last === undefined ? [] : [last], m.data.CreateDate);
    Object.assign(facts, {
      trust_service: t.service,
      trust_oidc: t.oidc,
      instance_profile: instanceProfile,
      nodegroup_role: nodegroups.length > 0,
      pod_identity: podIdentities.length > 0,
      external_trust: t.external,
      eks_observed: index.eksObserved.get(account) ?? false,
    });
  } else {
    const keys = index.keysByUser.get(record.resource.stable_id_h) ?? [];
    const active = keys.filter((k) => {
      const km = AccessKeyMaterial.safeParse(k.material);
      return km.success && km.data.Status === "Active";
    });
    for (const k of active) joins.push({ record: k, fields: ["material.Status"] });
    // GetAccountAuthorizationDetails returns no LoginProfile, so on a live estate the user record never says whether a
    // console password exists and every user read as a workload.
    const reportRow = m.data.Arn_h === undefined ? undefined : index.reportByArnH.get(m.data.Arn_h);
    const reportSaysConsole =
      reportRow !== undefined && ReportMaterial.safeParse(reportRow.material).data?.password_enabled === true;
    if (reportSaysConsole && reportRow !== undefined) {
      joins.push({ record: reportRow, fields: ["material.password_enabled"] });
    }
    const hasConsole = m.data.LoginProfile !== undefined || reportSaysConsole;
    // A user with no console password is not a workload by definition: that would make a service principal of an
    // engineer who works from the CLI: keys, an MFA device, and a policy that denies everything until the device
    // answers.
    const hasMfa = holdsOne(m.data.MFADevices, Device);
    if (hasMfa && !hasConsole) fields.push("material.MFADevices");
    shape = hasConsole || hasMfa ? "human" : "service";
    const lastUsed: string[] = [];
    const v = UserVolatile.safeParse(record.volatile);
    if (v.success && v.data.PasswordLastUsed !== undefined) lastUsed.push(v.data.PasswordLastUsed);
    for (const k of keys) {
      const kv = AccessKeyVolatile.safeParse(k.volatile);
      const d = kv.success ? kv.data.AccessKeyLastUsed?.LastUsedDate : undefined;
      if (d !== undefined) lastUsed.push(d);
    }
    const rv = reportRow === undefined ? undefined : ReportVolatile.safeParse(reportRow.volatile);
    if (rv?.success) {
      for (const d of [
        rv.data.password_last_used,
        rv.data.access_key_1_last_used_date,
        rv.data.access_key_2_last_used_date,
      ]) {
        if (d !== undefined) lastUsed.push(d);
      }
    }
    use = classifyUse(ctx.clock.now, lastUsed, m.data.CreateDate);
    const groups = m.data.GroupList_h?.filter((name) => name !== null).length ?? 0;
    if (groups > 0) fields.push("material.GroupList_h");
    Object.assign(facts, {
      groups,
      groups_unobserved: inherited?.unobserved ?? 0,
      active_keys: active.length,
      console: hasConsole,
      mfa: hasMfa,
    });
  }

  const conditioned = docs.reduce(
    (n, d) => n + d.statements.filter((s) => s.allow && s.conditioned && s.targetsAll).length,
    0,
  );
  const vacuous = docs.reduce(
    (n, d) => n + d.statements.filter((s) => s.allow && s.targetsAll).reduce((m, s) => m + s.vacuous, 0),
    0,
  );
  const out: Principal = {
    kind,
    record,
    docs,
    unresolved: inline.unresolved + attached.unresolved + (inherited?.unresolved ?? 0),
    groupsUnobserved: inherited?.unobserved ?? 0,
    unread:
      grantsUnread(inlineList, docs, boundary) ||
      (inherited === null
        ? marked(record, "PolicyInventoryComplete")
        : inherited.unread || userUnread(record, m.data.MFADevices)),
    ...boundary,
    shape,
    lastUse: use.lastUse,
    conditioned,
    vacuous,
    facts,
    fields,
    joins,
  };
  if (use.lastUsedDays !== undefined) out.lastUsedDays = use.lastUsedDays;
  return out;
}

// Something the principal holds, or the boundary that caps it, was not read. The tier says so only where no grant that
// was read outranks the gap, so a rule that lowers a grade asks here.
export function policiesUnread(p: Principal): boolean {
  return p.unresolved > 0 || p.groupsUnobserved > 0 || p.unread;
}

// Every policy document that lets someone into the role, grants to it or caps it was read whole. The normaliser says so
// on each record (PolicyDocumentsComplete): material omits an empty list, so a missing one there proves nothing. A
// record without the mark, a listed policy with no document and a statement that did not parse each leave a grant
// nobody has seen, and so does a policy known by its ARN alone. Only role and policy records carry the mark, so a user
// is never proven here.
export function roleGrantsReadWhole(p: Principal): boolean {
  if (p.kind !== "role" || p.unresolved > 0 || p.boundary === "unresolved" || !recordReadWhole(p.record)) return false;
  if (p.boundaryRecord !== undefined && !recordReadWhole(p.boundaryRecord)) return false;
  return p.docs.every((d) => !d.by_arn && (d.record === p.record || recordReadWhole(d.record)));
}

// The mark alone does not say the stored documents can be judged, nor which version of a policy is in force.
function recordReadWhole(r: EvidenceRecord): boolean {
  return (
    r.volatile.PolicyDocumentsComplete === true &&
    policyDocumentsStated(r.kind, r.material) &&
    (r.kind !== "iam.policy" || defaultDocument(r, true) !== null)
  );
}

// ---- clauses ----

// How far a grant reaches: every resource, every one of the kind its action is for, or the holder's own record alone.
export type Reach = "all" | "kind" | "self";
const REACHES: readonly Reach[] = ["self", "kind", "all"];
const wider = (a: Reach | undefined, b: Reach): Reach =>
  a !== undefined && REACHES.indexOf(a) > REACHES.indexOf(b) ? a : b;
const narrower = (a: Reach, b: Reach): Reach => (REACHES.indexOf(a) < REACHES.indexOf(b) ? a : b);

// Where a resource may be: the principal's own account or another, and a Region of its partition. IAM has none.
interface Place {
  own: boolean;
  in?: PartitionRegion;
}
const HERE: Place = { own: true };

function placesOf(kind: SparedKind, ownOnly: boolean, statements: readonly Stmt[]): Place[] {
  const accounts = ownOnly ? [true] : [true, false];
  if (regionless(kind)) return accounts.map((own) => ({ own }));
  const named = statements.flatMap((s) => [...(s.every ?? []), ...(s.spares?.every ?? [])]);
  const regions = regionsToTry(named.filter((e) => !regionless(e.kind)));
  return accounts.flatMap((own) => regions.map((region) => ({ own, in: region })));
}
// Whether an entry names every one of the kind that is at the place.
function namesEvery(entries: readonly Every[] | undefined, kind: SparedKind, at: Place, account: AccountId): boolean {
  return (
    entries?.some(
      (e) =>
        e.kind === kind &&
        (e.account === undefined || (at.own && e.account === account)) &&
        (at.in === undefined || entryReaches(e, at.in)),
    ) === true
  );
}
const everyAt = (s: Stmt, kind: SparedKind, at: Place, account: AccountId): boolean =>
  namesEvery(s.every, kind, at, account);
// Whether a statement is on the kind as a whole at the place. One of a NotResource is, but where what it leaves out is
// every one there; a Deny that spares fewer leaves no more than a grant on those few would. Where the record does not
// say what is left out, an Allow may still grant and a Deny proves nothing.
function covering(s: Stmt, kind: SparedKind, at: Place, account: AccountId): boolean {
  if (!s.targetsAll) return everyAt(s, kind, at, account);
  if (s.resources.includes("*")) return true;
  const every = s.spares?.every;
  return every === undefined ? s.allow : !namesEvery(every, kind, at, account);
}
// Every one of the kind in the principal's own account, in some Region at least.
function everyOne(s: Stmt, kind: ResourceKind, account: AccountId): boolean {
  return s.every !== undefined && placesOf(kind, true, [s]).some((at) => everyAt(s, kind, at, account));
}

function reachOf(s: Stmt, action: string, account: AccountId): Reach | undefined {
  if (s.targetsAll) return "all";
  const kind = ACTS_ON[action];
  return kind !== undefined && everyOne(s, kind, account) ? "kind" : undefined;
}

// One resource of a kind, by the hash of its ARN: the principal itself, a group or a key.
interface Named {
  kind: (typeof NAMED_KINDS)[number];
  h: KeyedHash | undefined;
  account: AccountId;
  in?: PartitionRegion;
  // Of a user, whether its ARN has no path; absent where the record does not say.
  atRoot?: boolean;
}
function named(record: EvidenceRecord, kind: Named["kind"]): Named {
  const h = record.kind === kind.replace(":", ".") ? ArnMaterial.safeParse(record.material).data?.Arn_h : undefined;
  const atRoot = record.volatile.AtRootPath;
  return { kind, h, account: record.source.account, ...(typeof atRoot === "boolean" ? { atRoot } : {}) };
}
const placeAt = (one: Named): Place => (one.in === undefined ? HERE : { own: true, in: one.in });
// Whether a pattern of the entries may name it.
const mayName = (some: readonly Every[], one: Named): boolean => namesEvery(some, one.kind, placeAt(one), one.account);
// Whether the entries name it by its own ARN, or as whichever user is calling; undefined where the record cannot say.
function namesOnly(
  entries: readonly string[],
  callingUser: readonly Caller[] | undefined,
  one: Named,
): boolean | undefined {
  if (one.h !== undefined && entries.includes(one.h)) return true;
  if (one.kind !== "iam:user") return false;
  const named = (callingUser ?? [])
    .filter((c) => c.account === undefined || c.account === one.account)
    .map((c) => (c.path === "root" ? one.atRoot : c.path === "any" ? true : undefined));
  return named.includes(true) || (named.includes(undefined) ? undefined : false);
}
// Whether a NotResource leaves it out; undefined where the record cannot say, as of a pattern that may name it.
function leavesOut(s: Stmt, one: Named): boolean | undefined {
  const { spares } = s;
  if (spares === undefined) return false;
  const own = namesOnly(spares.entries, spares.callingUser, one);
  if (spares.entries.includes("*") || own === true) return true;
  if (namesEvery(spares.every, one.kind, placeAt(one), one.account)) return true;
  const unsure = own === undefined || spares.every === undefined || one.h === undefined || mayName(spares.some, one);
  return unsure ? undefined : false;
}
// Whether a statement is on it. An Allow that may be stands, and a Deny that may be proves nothing.
function isOn(s: Stmt, one: Named): boolean | undefined {
  if (s.resources.includes("*")) return true;
  if (s.spares === undefined)
    return everyAt(s, one.kind, placeAt(one), one.account) || namesOnly(s.resources, s.callingUser, one);
  const out = leavesOut(s, one);
  return out === undefined ? undefined : !out;
}
// Whether the Allows given leave an action on it, past the Denies given.
const leftOn = (one: Named, allowing: readonly Stmt[] | undefined, denying: readonly Stmt[]): boolean =>
  allowing?.some((s) => isOn(s, one) !== false) !== false && !denying.some((s) => isOn(s, one) === true);

export interface Profile {
  wildcard_admin: Doc[];
  notaction_admin: Doc[];
  admin_managed: Doc[];
  admin_by_arn: boolean;
  pass_role: Doc[];
  create_function: Doc[];
  run_instances: Doc[];
  combos: Record<ComboKey, Doc[]>;
  iam_all: Doc[];
  guard_removal: Doc[];
  kms_star: Doc[];
  secret_read: Doc[];
  s3_get: Doc[];
  sts_assume: Doc[];
  // Escalation actions granted only under a restricting condition, excluding MFA-gated break-glass access.
  conditioned_privesc: Doc[];
  // How far each surviving action reaches, under the name it was judged by.
  reach: ReadonlyMap<string, Reach>;
}

// The widest reach of the clause's surviving actions. A clause that names none of them was judged on every resource.
export function widestReach(pr: Profile, actions: readonly string[]): Reach {
  let out: Reach | undefined;
  for (const a of actions) {
    const r = pr.reach.get(a);
    if (r !== undefined) out = wider(out, r);
  }
  return out ?? "all";
}
export const ESCALATION_REACH: readonly string[] = ESCALATION_ACTIONS;
const KMS_ALL = "kms:*";
// What changes a key or uses it. An action on no key, such as kms:ListKeys, is not here: denying it leaves every key.
const KEY_ACTIONS = [
  "CancelKeyDeletion",
  "CreateAlias",
  "CreateGrant",
  "Decapsulate",
  "Decrypt",
  "DeleteAlias",
  "DeleteImportedKeyMaterial",
  "DeriveSharedSecret",
  "DisableKey",
  "DisableKeyRotation",
  "EnableKey",
  "EnableKeyRotation",
  "Encapsulate",
  "Encrypt",
  "GenerateDataKey",
  "GenerateDataKeyPair",
  "GenerateDataKeyPairWithoutPlaintext",
  "GenerateDataKeyWithoutPlaintext",
  "GenerateMac",
  "ImportKeyMaterial",
  "PutKeyPolicy",
  "ReEncryptFrom",
  "ReEncryptTo",
  "ReplicateKey",
  "RetireGrant",
  "RevokeGrant",
  "RotateKeyOnDemand",
  "ScheduleKeyDeletion",
  "Sign",
  "SynchronizeMultiRegionKey",
  "TagResource",
  "UntagResource",
  "UpdateAlias",
  "UpdateKeyDescription",
  "UpdatePrimaryRegion",
  "Verify",
  "VerifyMac",
].map((name) => `kms:${name}`);
export const KMS_REACH: readonly string[] = [KMS_ALL];
export const READ_REACH: readonly string[] = [SECRET_READ, S3_GET, STS_ASSUME];

function granting(docs: readonly Doc[], pred: (s: Stmt) => boolean): Doc[] {
  return docs.filter((d) => d.statements.some(pred));
}

export function escalationGrants(pr: Profile): Doc[] {
  return [...pr.pass_role, ...pr.iam_all, ...pr.guard_removal, ...COMBO_KEYS.flatMap((k) => pr.combos[k])];
}

// A NotAction exception can narrow IAM without removing the grant's escalation paths.
// Keep full IAM checks strict and never promote a standalone action such as PassRole.
function broadGrant(s: Stmt): boolean {
  return adminGrant(s) || (s.notActions !== null && s.targetsAll && grantsAny(s, ESCALATION_ACTIONS));
}

export function administratorGrants(pr: Profile): Doc[] {
  // A boundary that leaves only named resources, or one kind of them, leaves no administrator.
  const whole = widestReach(pr, ESCALATION_REACH) === "all";
  const surviving = new Set(whole ? escalationGrants(pr) : pr.guard_removal);
  return [
    ...pr.wildcard_admin,
    ...pr.notaction_admin,
    ...pr.admin_managed,
    ...[...surviving].filter((doc) => doc.statements.some(broadGrant)),
  ];
}

// Match the removal action to the policy that actually limits this principal. A user cannot remove a group
// policy by deleting a user policy, and a boundary can itself forbid its removal.
function canRemoveGuard(p: Principal, grant: Doc, can: (action: string, on: Named) => boolean): boolean {
  const role = p.kind === "role";
  const self = named(p.record, `iam:${p.kind}`);
  if (
    p.boundary === "resolved" &&
    !permitsAll(p.boundaryStatements, "iam", self.account) &&
    can(role ? "iam:DeleteRolePermissionsBoundary" : "iam:DeleteUserPermissionsBoundary", self)
  )
    return true;
  return p.docs.some((d) => {
    if (d === grant || !d.statements.some((s) => restrictsService(s, "iam", self.account))) return false;
    if (d.via !== undefined) {
      const group = named(d.via.record, "iam:group");
      if (can(d.origin === "inline" ? "iam:DeleteGroupPolicy" : "iam:DetachGroupPolicy", group)) return true;
      // Leaving this group must preserve the broad grant.
      return grant.via?.record.eid !== d.via.record.eid && can("iam:RemoveUserFromGroup", group);
    }
    if (d.origin === "inline") return can(role ? "iam:DeleteRolePolicy" : "iam:DeleteUserPolicy", self);
    return can(role ? "iam:DetachRolePolicy" : "iam:DetachUserPolicy", self);
  });
}

// Curated profiles include AWS-managed grants on workloads and idle principals, plus group administrator
// grants inherited by active keys. Include those before subtracting Denies so the surviving actions stay visible.
export function profileOf(p: Principal, aws: "curated" | "all" = "curated"): Profile {
  const curated = aws === "all" || p.shape === "service" || p.lastUse === "stale" || p.lastUse === "never";
  const keyedUser = p.kind === "user" && Number(p.facts.active_keys) > 0;
  const hand = p.docs.filter((d) => d.origin !== "aws");
  const managed = p.docs.filter(
    (d) => d.origin === "aws" && (curated || (keyedUser && d.via !== undefined && d.statements.some(adminGrant))),
  );
  const specificDocs = [...hand, ...managed];
  const boundary = p.boundary === "resolved" ? p.boundaryStatements : undefined;
  const account = p.record.source.account;
  const statements = [...p.docs.flatMap((d) => d.statements), ...(boundary ?? [])];
  const everyDeny = statements.filter((s) => !s.allow && !s.conditioned);
  // The boundary caps how far an action reaches as well as whether it is allowed.
  const cap = (action: string): Reach | undefined => {
    if (boundary === undefined) return "all";
    let out: Reach | undefined;
    for (const s of boundary) {
      const r = s.allow && allows(s, action) ? reachOf(s, action, account) : undefined;
      if (r !== undefined) out = wider(out, r);
    }
    return out;
  };
  // A NotAction or a NotResource grant may itself exclude the removal, even in the absence of a Deny.
  const canRemove = (action: string, one: Named): boolean => {
    const { caps, cuts } = limitsOf(action);
    const grants = p.docs.flatMap((d) =>
      d.statements.filter((s) => s.allow && !s.conditioned && s.targetsAll && allows(s, action)),
    );
    return leftOn(one, grants, cuts) && leftOn(one, caps, []);
  };
  const iam =
    !everyDeny.some((s) => restrictsService(s, "iam", account)) &&
    (boundary === undefined || permitsAll(boundary, "iam", account));
  // The grants of all of IAM, where together they leave none of it out.
  const iamGrants = specificDocs.flatMap((d) => d.statements.filter(adminGrant));
  const onSome = (s: Stmt): boolean => kindsOf("iam").some((kind) => covering(s, kind, HERE, account));
  const full = new Set(iam && onWhole(iamGrants, "iam", account) ? iamGrants.filter(onSome) : []);
  // Where a Deny, the boundary or an exclusion takes administrator access away, what is left of the grant is judged
  // action by action.
  const specificGrant = (s: Stmt): boolean =>
    isSpecific(s) || (!full.has(s) && (isWildcardAdmin(s) || isNotActionAdmin(s)));
  const partsOf = (action: string): readonly string[] => (action === KMS_ALL ? KEY_ACTIONS : [action]);
  const placesFor = (kind: SparedKind, action: string): Place[] =>
    placesOf(kind, action.startsWith("iam:"), statements);
  // The boundary's Allows and the Denies that name an action, found once for each.
  const limited = new Map<string, { caps: Stmt[] | undefined; cuts: Stmt[] }>();
  const limitsOf = (part: string): { caps: Stmt[] | undefined; cuts: Stmt[] } => {
    const known = limited.get(part);
    if (known !== undefined) return known;
    const limits = {
      caps: boundary?.filter((s) => s.allow && allows(s, part)),
      cuts: everyDeny.filter((s) => allows(s, part)),
    };
    limited.set(part, limits);
    return limits;
  };
  // The places where the grants keep an action on every one of a kind, past the boundary and the Denies. Without a grant,
  // where the boundary would keep it for any. With `whole`, only a grant and a boundary that name no resources count.
  const kept = (
    kind: SparedKind,
    part: string,
    places: readonly Place[],
    grants?: readonly Stmt[],
    whole = false,
  ): Place[] => {
    const { caps: capping, cuts } = limitsOf(part);
    const caps = capping?.filter((s) => !whole || s.targetsAll);
    const given = grants?.filter((s) => (!whole || s.targetsAll) && allows(s, part));
    if (given?.length === 0 || caps?.length === 0) return [];
    const some = (list: readonly Stmt[], at: Place): boolean => list.some((s) => covering(s, kind, at, account));
    return places.filter(
      (at) => (given === undefined || some(given, at)) && (caps === undefined || some(caps, at)) && !some(cuts, at),
    );
  };
  // What is left of a grant on every one of a kind, or on everything: somewhere, and for every key one same action, that
  // the grant, the boundary and the Denies all leave. IAM writes stay in the caller's own account.
  const survives = (kind: SparedKind, action: string, grant?: Stmt): boolean => {
    const places = placesFor(kind, action);
    return partsOf(action).some((part) => kept(kind, part, places, grant && [grant]).length > 0);
  };
  // Whether the grants together leave one same action on everything: in every Region of a partition, in this account and
  // in others. An account is in one partition.
  const unrestricted = (kind: SparedKind, action: string, grants: readonly Stmt[]): boolean => {
    const places = placesFor(kind, action);
    return partsOf(action).some((part) => {
      const left = new Set(kept(kind, part, places, grants, true));
      return places.some(({ in: one }) => places.every((at) => at.in?.partition !== one?.partition || left.has(at)));
    });
  };
  const self = named(p.record, `iam:${p.kind}`);
  const everyKey = (s: Stmt): boolean => everyOne(s, "kms:key", account);
  // Writing its own policies raises a principal no further than its boundary: that counts where the boundary and the
  // Denies leave open what is reported when a principal holds it, or the way out of the boundary.
  const leaves = (action: string, grant?: Stmt): boolean => survives(LEFT_ON[action] as SparedKind, action, grant);
  const escapes =
    boundary === undefined ||
    survives("kms:key", KMS_ALL) ||
    [SECRET_READ, S3_GET, STS_ASSUME, ...ESCALATION_ACTIONS].some((a) => leaves(a)) ||
    BOUNDARY_WRITES[p.kind].some((a) => leftOn(self, limitsOf(a).caps, limitsOf(a).cuts));
  // Whether a statement singles the principal out, or may: an Allow that names it, or a Deny that leaves it out by name.
  const singles = (s: Stmt): boolean =>
    s.allow
      ? namesOnly(s.resources, s.callingUser, self) !== false
      : s.spares !== undefined && namesOnly(s.spares.entries, s.spares.callingUser, self) !== false;
  // Whether a grant leaves the principal to write its own policies, where one of what decides it singles it out. Short
  // of that, a grant on some roles by a pattern says nothing of this one.
  const raisesItself = (action: string, grant: Stmt): boolean => {
    if (RAISES_ITSELF[action] !== p.kind || !escapes) return false;
    const { caps, cuts } = limitsOf(action);
    return [grant, ...(caps ?? []), ...cuts].some(singles) && leftOn(self, [grant], cuts) && leftOn(self, caps, []);
  };
  const reach = new Map<string, Reach>();
  const specific = (action: string): Doc[] => {
    const limit = cap(action);
    const wide: Stmt[] = [];
    const found = new Set<Reach>();
    const docs = specificDocs.filter((d) => {
      let granted = false;
      for (const s of d.statements) {
        if (!allows(s, action) || !(specificGrant(s) || partial(s))) continue;
        const own = reachOf(s, action, account);
        let r: Reach;
        if (own !== undefined && limit !== undefined && leaves(action, s)) r = narrower(own, limit);
        else if (raisesItself(action, s)) r = "self";
        else continue;
        if (r === "all") wide.push(s);
        found.add(r);
        granted = true;
      }
      return granted;
    });
    // One Region left proves the grant, and not that it is on everything.
    if (wide.length > 0 && !unrestricted(LEFT_ON[action] as SparedKind, action, wide)) {
      found.delete("all");
      found.add("kind");
    }
    for (const r of found) reach.set(action, wider(reach.get(action), r));
    return docs;
  };
  const everyKeyAction = (s: Stmt): boolean => {
    if (!allowsKeys(s)) return false;
    if (!specificGrant(s) && !(partial(s) && everyKey(s))) return false;
    return survives("kms:key", KMS_ALL, s);
  };
  const kmsStar = specificDocs.filter((d) => d.statements.some(everyKeyAction));
  // Every statement is judged, so the reach is the widest whatever their order.
  const keyGrants = kmsStar.flatMap((d) => d.statements.filter(everyKeyAction));
  if (keyGrants.length > 0) reach.set(KMS_ALL, unrestricted("kms:key", KMS_ALL, keyGrants) ? "all" : "kind");
  const combos = Object.fromEntries(COMBO_KEYS.map((k) => [k, specific(COMBOS[k])])) as Record<ComboKey, Doc[]>;
  const adminManaged = granting(managed, (s) => full.has(s));
  return {
    wildcard_admin: granting(hand, (s) => full.has(s) && isWildcardAdmin(s)),
    notaction_admin: granting(hand, (s) => full.has(s) && isNotActionAdmin(s)),
    admin_managed: adminManaged,
    admin_by_arn: adminManaged.some((d) => d.by_arn),
    pass_role: specific(PASS_ROLE),
    create_function: specific(CREATE_FUNCTION),
    run_instances: specific(RUN_INSTANCES),
    combos,
    iam_all: granting(hand, (s) => full.has(s) && isSpecific(s)),
    guard_removal: iam
      ? []
      : granting(specificDocs, (s) => s.targetsAll && grantsAny(s, ESCALATION_ACTIONS)).filter((d) =>
          canRemoveGuard(p, d, canRemove),
        ),
    kms_star: kmsStar,
    secret_read: specific(SECRET_READ),
    s3_get: specific(S3_GET),
    sts_assume: specific(STS_ASSUME),
    conditioned_privesc: granting(
      specificDocs,
      (s) =>
        s.allow &&
        s.conditioned &&
        s.targetsAll &&
        ((s.notActions === null && !s.actions.some(allActions)) || (!s.requiresMfa && allowsAll(s, "iam"))) &&
        ESCALATION_ACTIONS.some((a) => allows(s, a) && leaves(a, s)),
    ),
    reach,
  };
}

export function sameAccountRootTrust(p: Principal): "unconditioned" | "conditioned" | null {
  const policy = PolicyTree.safeParse(p.record.material.AssumeRolePolicyDocument);
  if (p.kind !== "role" || !policy.success) return null;
  let conditioned = false;
  for (const raw of policy.data.Statement) {
    const s = StatementTree.safeParse(raw);
    if (
      !s.success ||
      s.data.Effect !== "Allow" ||
      !s.data.Action?.some((action) => action.toLowerCase() === "sts:assumerole") ||
      !s.data.Principal?.AWS?.some((a) => a.kind === "root" && a.account === p.record.source.account)
    )
      continue;
    if (summariseConditions(s.data.Condition).restricting === 0) return "unconditioned";
    conditioned = true;
  }
  return conditioned ? "conditioned" : null;
}

export function unscopedServiceGrants(p: Principal): Doc[] {
  const account = p.record.source.account;
  const capped = p.boundary === "resolved" ? p.boundaryStatements : [];
  const statements = [...p.docs.flatMap((d) => d.statements), ...capped];
  return p.docs.filter((doc) =>
    doc.statements.some(
      (s) =>
        isSpecific(s) &&
        s.notActions === null &&
        s.resources.includes("*") &&
        s.actions.some((action) => {
          const service = /^([a-z0-9-]+):\*$/i.exec(action)?.[1];
          return (
            service !== undefined &&
            !statements.some((d) => restrictsService(d, service.toLowerCase(), account)) &&
            (p.boundary === "none" || permitsAll(p.boundaryStatements, service.toLowerCase(), account))
          );
        }),
    ),
  );
}

// ---- funds ----

// A key policy is the gate on every IAM grant for its key: an IAM statement reaches a key in its own account unless the
// key's policy was read and hands no funds action to that account, and a key in another account only when that key's
// policy hands a funds action to the principal's account.
function reachable(key: SigningKey, account: AccountId): boolean {
  return key.delegates === null ? key.account === account : key.delegates.has(account);
}

// Whether an Allow may be on the key. An exact entry is on the key whose ARN hash it is. A pattern is a hash the rule
// cannot read: what is said beside the entries tells which keys it may name. Where the record does not say, it is taken
// to be on every key, but for one that names every key of some place, said once for each of those.
function mayBeOn(s: Stmt, key: Named): boolean {
  if (s.targetsAll) return leavesOut(s, key) !== true;
  if (isOn(s, key) !== false) return true;
  if (s.some !== undefined) return mayName(s.some, key);
  const placed = s.every?.filter((e) => e.kind === key.kind).length ?? 0;
  return s.resources.filter((r) => r.startsWith("wild:")).length > placed;
}
function keysReached(s: Stmt, account: AccountId, index: IamIndex): SigningKey[] {
  return index.signingKeys.filter((k) => reachable(k, account) && mayBeOn(s, k.one));
}

// A listed API matches by its resource entry.
const EXECUTE_API_SERVICE = "execute-api";
function aimedAtApis(s: Stmt): boolean {
  if (s.notActions !== null) return true;
  return s.actions.every((a) => a === "*" || a.toLowerCase().startsWith(`${EXECUTE_API_SERVICE}:`));
}
function reachesSigningApi(s: Stmt, account: AccountId, index: IamIndex): boolean {
  if (s.resources.some((r) => index.signingApis.has(r))) return true;
  const broad = s.targetsAll || (aimedAtApis(s) && s.resources.some((r) => r.startsWith("wild:")));
  return broad && index.signingApiAccounts.has(account);
}

const ArnMaterial = z.looseObject({ Arn_h: KeyedHashSchema.optional() });

function fundsDocs(p: Principal, index: IamIndex): Doc[] {
  const account = p.record.source.account;
  // A resolved boundary caps an IAM grant when it permits the action on no resource the grant is for; one scoped to the
  // key still permits it.
  const capped = p.boundary === "resolved" ? p.boundaryStatements : undefined;
  const limits = [...p.docs.flatMap((d) => d.statements), ...(capped ?? [])].filter((s) => !s.allow && !s.conditioned);
  const apiActions = SIGNING_API_ACTIONS.filter(
    (a) =>
      !limits.some((s) => explicitDeny(s) && allows(s, a)) && capped?.some((s) => s.allow && allows(s, a)) !== false,
  );
  const signs = (s: Stmt, k: SigningKey): boolean =>
    SIGNING_KEY_ACTIONS.some(
      (a) =>
        allows(s, a) &&
        !limits.some((d) => allows(d, a) && isOn(d, k.one) === true) &&
        capped?.some((c) => c.allow && allows(c, a) && mayBeOn(c, k.one)) !== false,
    );
  const out: Doc[] = [];
  for (const d of p.docs) {
    const keys = new Map<string, SigningKey>();
    let api = false;
    for (const s of d.statements) {
      if (grantsAny(s, SIGNING_KEY_ACTIONS))
        for (const k of keysReached(s, account, index)) if (signs(s, k)) keys.set(k.record.eid, k);
      if (grantsAny(s, apiActions) && reachesSigningApi(s, account, index)) api = true;
    }
    if (keys.size > 0) {
      const joins = [...keys.values()]
        .map((k) => k.record)
        .sort(byEid)
        .map((record) => ({ record, fields: KEY_FIELDS }));
      out.push({ ...d, joins });
    } else if (api) {
      out.push(d);
    }
  }
  // A key policy that names the principal grants whatever its boundary says: how a boundary bounds a resource-policy
  // grant depends on the principal type, and is not inferred here.
  if (p.record.kind !== "iam.role" && p.record.kind !== "iam.user") return out;
  const arn = ArnMaterial.safeParse(p.record.material);
  const arnH = arn.success ? arn.data.Arn_h : undefined;
  if (arnH !== undefined) out.push(...(index.keyPolicyGrants.get(arnH) ?? []));
  return out;
}

// ---- tier ----

export interface Privilege {
  tier: PrivilegeTier;
  // The documents that decide the tier: the granting ones for admin, funds, privesc and data; every resolved document
  // the principal holds for scoped, unresolved and unobserved_groups.
  docs: Doc[];
  // As the principal counts them.
  unresolved: number;
}

export function privilegeOf(ctx: RuleCtx, index: IamIndex, record: EvidenceRecord): Privilege {
  const p = record.kind === "iam.role" || record.kind === "iam.user" ? principalOf(ctx, index, record) : null;
  return p === null ? { tier: "unresolved", docs: [], unresolved: 0 } : tierOf(p, index);
}

// One version of an iam.policy record read as a principal's only grant, with no boundary: what that version grants the
// moment it becomes the default.
export function policyVersionPrivilege(index: IamIndex, record: EvidenceRecord, version: number): Privilege {
  const m = PolicyMaterial.safeParse(record.material);
  const tree = record.kind === "iam.policy" && m.success ? m.data.PolicyVersionList[version]?.Document : undefined;
  if (!m.success || tree === undefined) return { tier: "unresolved", docs: [], unresolved: 0 };
  const origin: Origin = m.data.Arn !== undefined && AWS_MANAGED_ARN.test(m.data.Arn) ? "aws" : "customer";
  const doc: Doc = {
    origin,
    record,
    fields: [`material.PolicyVersionList[${version}].Document`],
    statements: heldStatements(record, tree, index),
    by_arn: false,
  };
  // The policy record stands in for the holder: its account decides which signing keys and APIs Resource * reaches, and
  // nothing about use, shape or groups applies.
  return tierOf(
    {
      kind: "role",
      record,
      docs: [doc],
      unresolved: 0,
      groupsUnobserved: 0,
      unread: false,
      boundary: "none",
      boundaryStatements: [],
      shape: "unknown",
      lastUse: "unknown",
      conditioned: 0,
      vacuous: 0,
      facts: {},
      fields: [],
      joins: [],
    },
    index,
  );
}

// The fold both entry points share: the strongest presence tier with a granting document, then the gap tiers.
export function tierOf(p: Principal, index: IamIndex): Privilege {
  const pr = profileOf(p, "all");
  const presence: readonly (readonly [PrivilegeTier, () => Doc[]])[] = [
    ["admin", () => [...pr.wildcard_admin, ...pr.notaction_admin, ...pr.admin_managed]],
    ["funds", () => fundsDocs(p, index)],
    ["privesc", () => escalationGrants(pr)],
    ["data", () => [...pr.kms_star, ...pr.secret_read, ...pr.s3_get, ...pr.sts_assume]],
  ];
  for (const [tier, granted] of presence) {
    const docs = granted();
    if (docs.length > 0) return { tier, docs: [...new Set(docs)], unresolved: p.unresolved };
  }
  const docs = [...p.docs];
  if (p.groupsUnobserved > 0) return { tier: "unobserved_groups", docs, unresolved: p.unresolved };
  if (p.unresolved > 0 || p.unread) return { tier: "unresolved", docs, unresolved: p.unresolved };
  return { tier: "scoped", docs, unresolved: 0 };
}
