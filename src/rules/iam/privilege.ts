import { z } from "zod";
import type { AccountId, EvidenceRecord, Facts, FieldPath, IsoDateTime, KeyedHash } from "../../model/index.js";
import { KeyedHash as KeyedHashSchema } from "../../model/index.js";
import { parseConditions, restrictingCondition, summariseConditions } from "../conditions.js";
import {
  actionCovers,
  allActions,
  broadResources,
  coversService as coversAll,
  touchesService as touches,
} from "../shared/glob.js";
import type { RuleCtx, SigningApiRef } from "../types.js";

// Shared IAM privilege reading.

// A principal with no recorded use for this long (RoleLastUsed, password, key last-used) is stale.
export const STALE_DAYS = 90;
const DAY_MS = 24 * 3600 * 1000;
const AWS_MANAGED_ARN = /^arn:[a-z-]+:iam::aws:policy\//;
const ADMIN_BY_ARN: ReadonlyMap<string, readonly string[]> = new Map([
  ["arn:aws:iam::aws:policy/AdministratorAccess", ["*"]],
  ["arn:aws:iam::aws:policy/IAMFullAccess", ["iam:*"]],
]);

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
  // "on others": only a bare * resource says so; a self-scoped or pattern resource is a hash the rule cannot read.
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
const SECRET_READS = ["secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue"] as const;
const S3_GET = "s3:GetObject";
const STS_ASSUME = "sts:AssumeRole";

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
const StatementTree = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]),
  incomplete: z.boolean().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.array(z.string()).optional(),
  Principal: PrincipalTree.optional(),
  Condition: z.array(z.unknown()).optional(),
});
const PolicyTree = z.looseObject({ Statement: z.array(z.unknown()).default([]) });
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
const Attachment = z.looseObject({ PolicyArn: z.string().optional(), PolicyArn_h: KeyedHashSchema.optional() });
const Inline = z.looseObject({ PolicyDocument: z.unknown().optional() });
const Boundary = z.looseObject({
  PermissionsBoundaryArn: z.string().optional(),
  PermissionsBoundaryArn_h: KeyedHashSchema.optional(),
});
const PrincipalMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  AttachedManagedPolicies: z.array(Attachment.catch({})).default([]),
  PermissionsBoundary: Boundary.optional(),
  // roles
  AssumeRolePolicyDocument: z.unknown().optional(),
  RolePolicyList: z.array(Inline).default([]),
  InstanceProfileList: z.array(z.unknown()).default([]),
  // users
  UserPolicyList: z.array(Inline.catch({})).default([]),
  GroupList_h: z.array(KeyedHashSchema.nullable().catch(null)).default([]),
  MFADevices: z.array(z.unknown()).default([]),
  LoginProfile: z.unknown().optional(),
});
const GroupMaterial = z.looseObject({
  GroupName_h: KeyedHashSchema.optional(),
  AttachedManagedPolicies: z.array(Attachment.catch({})).default([]),
  GroupPolicyList: z.array(Inline.catch({})).default([]),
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

export interface Stmt {
  allow: boolean;
  // Action form: patterns granted. NotAction form (notActions !== null): patterns excluded from everything.
  actions: readonly string[];
  notActions: readonly string[] | null;
  targetsAll: boolean;
  // Resource entries as normalised ("*", "wild:<h>", "<h>"); empty for a NotResource or trust statement.
  resources: readonly string[];
  // A restricting condition is present; `vacuous` counts the entries that restrict nothing.
  conditioned: boolean;
  requiresMfa?: boolean;
  vacuous: number;
}

function statementOf(raw: unknown): Stmt | null {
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
  return {
    allow: d.Effect === "Allow",
    actions,
    notActions: notForm ? (d.NotAction ?? []) : null,
    targetsAll: broadResources(d),
    resources: d.Resource ?? [],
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
}

export function statementsOf(tree: unknown): Stmt[] {
  const parsed = PolicyTree.safeParse(tree);
  if (!parsed.success) return [];
  const out: Stmt[] = [];
  for (const raw of parsed.data.Statement) {
    const s = statementOf(raw);
    if (s !== null) out.push(s);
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
    const stmt = statementOf(raw);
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
export function allows(s: Stmt, action: string): boolean {
  return s.notActions === null ? covers(s.actions, action) : !covers(s.notActions, action);
}
function allowsAll(s: Stmt, service: string): boolean {
  return s.notActions === null ? coversService(s.actions, service) : !touchesService(s.notActions, service);
}
// NotResource is broad for an Allow, but a Deny must cover every resource to cancel a grant here.
function explicitDeny(s: Stmt): boolean {
  return !s.allow && !s.conditioned && s.resources.includes("*");
}
function restrictsService(s: Stmt, service: string): boolean {
  return (
    explicitDeny(s) &&
    (s.notActions === null ? touchesService(s.actions, service) : !coversService(s.notActions, service))
  );
}
function deniesOf(p: Principal): Stmt[] {
  const denies = p.docs.flatMap((d) => d.statements.filter(explicitDeny));
  if (p.boundary === "resolved") denies.push(...p.boundaryStatements.filter(explicitDeny));
  return denies;
}
function adminGrant(s: Stmt): boolean {
  return s.allow && !s.conditioned && s.targetsAll && allowsAll(s, "iam");
}
export function grantsFullAdmin(statements: readonly Stmt[]): boolean {
  return statements.some(adminGrant) && !statements.some((s) => restrictsService(s, "iam"));
}

// A new user's privilege chain still matters when only part of IAM is available.
export function grantsAdmin(statements: readonly Stmt[]): boolean {
  return (
    grantsFullAdmin(statements) ||
    ESCALATION_ACTIONS.some(
      (action) =>
        statements.some((s) => s.allow && !s.conditioned && s.targetsAll && allows(s, action)) &&
        !statements.some((s) => explicitDeny(s) && allows(s, action)),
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
function permitsAll(stmts: readonly Stmt[], service: string): boolean {
  return (
    stmts.some((s) => s.allow && s.targetsAll && allowsAll(s, service)) &&
    !stmts.some((s) => restrictsService(s, service))
  );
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
  // Funds tier: secp256k1 SIGN_VERIFY keys in eid order and by ARN hash; the key policies naming a principal, by the
  // principal's ARN hash; the listed signing APIs as policy resource entries, and the accounts that host them.
  signingKeys: SigningKey[];
  signingKeyByArnH: Map<KeyedHash, SigningKey>;
  keyPolicyGrants: Map<KeyedHash, Doc[]>;
  signingApis: Set<string>;
  signingApiAccounts: Set<AccountId>;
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
    const key: SigningKey = { record: r, account, delegates: policy === null ? null : delegatesOf(policy, account) };
    index.signingKeys.push(key);
    if (m.data.Arn_h !== undefined) index.signingKeyByArnH.set(m.data.Arn_h, key);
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

export function buildIamIndex(ctx: RuleCtx): IamIndex {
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
    signingKeyByArnH: new Map(),
    keyPolicyGrants: new Map(),
    signingApis: new Set(),
    signingApiAccounts: new Set(),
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
  unresolved: number;
  // Users: memberships whose iam.group record this run does not hold, so what they grant is unread.
  groupsUnobserved: number;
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
  attachments: readonly z.infer<typeof Attachment>[],
  index: IamIndex,
): { docs: Doc[]; unresolved: number } {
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
        statements: statementsOf(found.tree),
        tree: found.tree,
        by_arn: false,
      });
      continue;
    }
    const byArn = literal === undefined ? undefined : ADMIN_BY_ARN.get(literal);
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

function inlineDocs(record: EvidenceRecord, list: readonly z.infer<typeof Inline>[], key: string): Doc[] {
  const docs: Doc[] = [];
  list.forEach((entry, i) => {
    if (entry.PolicyDocument === undefined) return;
    docs.push({
      origin: "inline",
      record,
      fields: [`material.${key}[${i}].PolicyDocument`],
      statements: statementsOf(entry.PolicyDocument),
      tree: entry.PolicyDocument,
      by_arn: false,
    });
  });
  return docs;
}

// What a user holds through its groups: every readable group's inline and attached documents, each marked with the
// group, and the memberships no iam.group record answers for.
function groupGrants(
  user: EvidenceRecord,
  memberships: readonly (KeyedHash | null)[],
  index: IamIndex,
): { docs: Doc[]; unresolved: number; unobserved: number } {
  const docs: Doc[] = [];
  let unresolved = 0;
  let unobserved = 0;
  for (const nameH of memberships) {
    const group = nameH === null ? undefined : index.groupByName.get(groupKey(user.source.account, nameH));
    const m = group === undefined ? undefined : GroupMaterial.safeParse(group.material);
    if (group === undefined || m === undefined || !m.success) {
      unobserved += 1;
      continue;
    }
    for (const d of inlineDocs(group, m.data.GroupPolicyList, "GroupPolicyList")) {
      docs.push({ ...d, via: { record: group, fields: ["material.GroupName_h"] } });
    }
    const attached = resolveAttachments(group, m.data.AttachedManagedPolicies, index);
    for (const d of attached.docs) {
      docs.push({ ...d, via: { record: group, fields: ["material.AttachedManagedPolicies", "material.GroupName_h"] } });
    }
    unresolved += attached.unresolved;
  }
  return { docs, unresolved, unobserved };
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
  return { boundary: "resolved", boundaryStatements: statementsOf(found.tree), boundaryRecord: record };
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
  const docs: Doc[] = inlineDocs(record, inlineList, inlineKey);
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
    const listed = m.data.InstanceProfileList.length > 0;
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
    const hasMfa = m.data.MFADevices.length > 0;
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
    if (m.data.GroupList_h.length > 0) fields.push("material.GroupList_h");
    Object.assign(facts, {
      groups: m.data.GroupList_h.length,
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
    unresolved: attached.unresolved + (inherited?.unresolved ?? 0),
    groupsUnobserved: inherited?.unobserved ?? 0,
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

// ---- clauses ----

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
}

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
  const surviving = new Set(escalationGrants(pr));
  return [
    ...pr.wildcard_admin,
    ...pr.notaction_admin,
    ...pr.admin_managed,
    ...[...surviving].filter((doc) => doc.statements.some(broadGrant)),
  ];
}

// Match the removal action to the policy that actually limits this principal. A user cannot remove a group
// policy by deleting a user policy, and a boundary can itself forbid its removal.
function canRemoveGuard(p: Principal, grant: Doc, can: (action: string) => boolean): boolean {
  const role = p.kind === "role";
  if (
    p.boundary === "resolved" &&
    !permitsAll(p.boundaryStatements, "iam") &&
    can(role ? "iam:DeleteRolePermissionsBoundary" : "iam:DeleteUserPermissionsBoundary")
  )
    return true;
  return p.docs.some((d) => {
    if (d === grant || !d.statements.some((s) => restrictsService(s, "iam"))) return false;
    if (d.via !== undefined) {
      if (can(d.origin === "inline" ? "iam:DeleteGroupPolicy" : "iam:DetachGroupPolicy")) return true;
      // Leaving this group must preserve the broad grant.
      return grant.via?.record.eid !== d.via.record.eid && can("iam:RemoveUserFromGroup");
    }
    if (d.origin === "inline") return can(role ? "iam:DeleteRolePolicy" : "iam:DeleteUserPolicy");
    return can(role ? "iam:DetachRolePolicy" : "iam:DetachUserPolicy");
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
  const denies = deniesOf(p);
  const boundary = p.boundary === "resolved" ? p.boundaryStatements : undefined;
  const open = (action: string): boolean =>
    !denies.some((s) => allows(s, action)) && (boundary === undefined || permits(boundary, action));
  // A NotAction grant may itself exclude the removal action, even in the absence of a Deny.
  const canRemove = (action: string): boolean =>
    open(action) &&
    p.docs.some((d) => d.statements.some((s) => s.allow && !s.conditioned && s.targetsAll && allows(s, action)));
  const full = (service: string): boolean =>
    !denies.some((s) => restrictsService(s, service)) && (boundary === undefined || permitsAll(boundary, service));
  const iam = full("iam");
  const kms = full("kms");
  const escalation = ESCALATION_ACTIONS.filter(open);
  // A boundary Allow can limit IAM just as a Deny can. Judge the remaining escalation grants individually.
  const limited = denies.some((s) => restrictsService(s, "iam")) || (!iam && escalation.length > 0);
  const specificGrant = (s: Stmt): boolean => isSpecific(s) || (limited && (isWildcardAdmin(s) || isNotActionAdmin(s)));
  const specific = (action: string): Doc[] =>
    open(action) ? granting(specificDocs, (s) => specificGrant(s) && allows(s, action)) : [];
  const combos = Object.fromEntries(COMBO_KEYS.map((k) => [k, specific(COMBOS[k])])) as Record<ComboKey, Doc[]>;
  const reads = SECRET_READS.filter(open);
  const adminManaged = iam ? granting(managed, adminGrant) : [];
  return {
    wildcard_admin: iam ? granting(hand, isWildcardAdmin) : [],
    notaction_admin: iam ? granting(hand, isNotActionAdmin) : [],
    admin_managed: adminManaged,
    admin_by_arn: adminManaged.some((d) => d.by_arn),
    pass_role: specific(PASS_ROLE),
    create_function: specific(CREATE_FUNCTION),
    run_instances: specific(RUN_INSTANCES),
    combos,
    iam_all: iam ? granting(hand, (s) => isSpecific(s) && allowsAll(s, "iam")) : [],
    guard_removal: iam
      ? []
      : granting(specificDocs, (s) => s.targetsAll && grantsAny(s, ESCALATION_ACTIONS)).filter((d) =>
          canRemoveGuard(p, d, canRemove),
        ),
    kms_star: kms ? granting(specificDocs, (s) => specificGrant(s) && allowsAll(s, "kms")) : [],
    secret_read: granting(specificDocs, (s) => specificGrant(s) && reads.some((a) => allows(s, a))),
    s3_get: specific(S3_GET),
    sts_assume: specific(STS_ASSUME),
    conditioned_privesc: granting(
      specificDocs,
      (s) =>
        s.allow &&
        s.conditioned &&
        s.targetsAll &&
        ((s.notActions === null && !s.actions.some(allActions)) || (!s.requiresMfa && allowsAll(s, "iam"))) &&
        escalation.some((a) => allows(s, a)),
    ),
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
  const denies = deniesOf(p);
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
            !denies.some((d) => restrictsService(d, service.toLowerCase())) &&
            (p.boundary === "none" || permitsAll(p.boundaryStatements, service.toLowerCase()))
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

// A pattern resource is a keyed hash the rule cannot read, so it is taken to reach every signing key the account's
// grants reach, as Resource * does; an exact entry reaches the key whose ARN hash it is.
function keysReached(s: Stmt, account: AccountId, index: IamIndex): SigningKey[] {
  const broad = s.targetsAll || s.resources.some((r) => r.startsWith("wild:"));
  const named = s.resources.map((r) => index.signingKeyByArnH.get(r)).filter((k): k is SigningKey => k !== undefined);
  return (broad ? index.signingKeys : named).filter((k) => reachable(k, account));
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
  // A resolved boundary caps an IAM grant when it permits the action on no resource at all; one scoped to the key
  // still permits it.
  const denies = deniesOf(p);
  const open = (actions: readonly string[]): string[] =>
    actions.filter(
      (a) =>
        !denies.some((s) => allows(s, a)) &&
        (p.boundary !== "resolved" || p.boundaryStatements.some((s) => s.allow && allows(s, a))),
    );
  const keyActions = open(SIGNING_KEY_ACTIONS);
  const apiActions = open(SIGNING_API_ACTIONS);
  const out: Doc[] = [];
  for (const d of p.docs) {
    const keys = new Map<string, SigningKey>();
    let api = false;
    for (const s of d.statements) {
      if (grantsAny(s, keyActions)) for (const k of keysReached(s, account, index)) keys.set(k.record.eid, k);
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
  // Attachments whose document is not in the snapshot.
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
    statements: statementsOf(tree),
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
  if (p.unresolved > 0) return { tier: "unresolved", docs, unresolved: p.unresolved };
  return { tier: "scoped", docs, unresolved: 0 };
}
