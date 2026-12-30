import { z } from "zod";
import { hasRoleHistory } from "../../diff/role-history.js";
import type {
  AccountId,
  Eid,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  Finding,
  FindingResource,
  KeyedHash,
  Sev,
  Sha256Hex,
  Tid,
} from "../../model/index.js";
import { EVENT_FAMILIES, fingerprintFor, GLOBAL_REGION, ruleMajor } from "../../model/index.js";
import { passesDeployerRole } from "../../normalise/events.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { eventNeeds, gateChecks, HELD_MAX_AGE_HOURS } from "../checks.js";
import { trailViewOfRecord } from "../clauses/trail-view.js";
import { chainStep } from "../clauses/V-003.js";
import { citationProvenance, isVerifiedTrue, type VerifiedFact, verified } from "../facts/index.js";
import {
  administratorGrants,
  type Doc,
  grantsAdmin,
  grantsFullAdmin,
  isNotActionAdmin,
  isWildcardAdmin,
  listOf,
  principalOf,
  privilegeOf,
  profileOf,
  statementsOf,
} from "../iam/privilege.js";
import { ownFuseRotation } from "../shared/deploy-window.js";
import {
  type CheckDecl,
  type Rule,
  type RuleCtx,
  type RuleNeed,
  type ScopeRef,
  type Snapshot,
  stateSnapshot,
} from "../types.js";
import { ROLE_WRITES, type RoleContext, roleContext, roleHistory } from "./role-creation-context.js";

// V-003 New / privileged principals (aws ID-04, ID-16, DR-01; T1136.003, T1098). Four clauses over the
// identity and key event families and the iam snapshot:
//   1. CreateUser / CreateRole by a non-deployer (principal.is_deployer is the I7 conjunction, computed once by
//      the normaliser), plus a deployer-created role with observed privilege.
//   2. CreateUser → AttachUserPolicy | PutUserPolicy | AddUserToGroup(admin) | CreateAccessKey |
//      CreateLoginProfile on the same user within 15 min, any caller. "Same user" is request.userName, the
//      per-run handle the normaliser keeps for the target (one HandleTable per run, so equality is identity;
//      the handle never reaches facts, titles or the fingerprint). Privilege of an attached policy is decided
//      from the two admin AWS-owned ARNs, else from the iam.policy record's default version (a customer policy
//      joined by its keyed ARN, an AWS-owned one by its literal ARN); an attachment the snapshot cannot resolve is
//      undecided, never skipped. For attached and inline policies, administrator access or a surviving
//      escalation grant counts. An inherited admin grant must match the added group by keyed name.
//   3. CreatePolicyVersion(setAsDefault) / SetDefaultPolicyVersion by a non-deployer on a policy the snapshot
//      shows attached (AttachmentCount or PermissionsBoundaryUsageCount > 0); a policy the snapshot does not
//      carry is unobserved.
//   5. DEPLOYER_ROLE_PASSED: a stack-starting call that handed CloudFormation a deployer role,
//      by a principal not itself `iac`; HIGH. The other clauses keep is_deployer (I7) and their fingerprints.
//   4. Principal-set diff: an iam.user / iam.role NEW since baseline that no successful creation event
//      explains is an absence claim (I1: OK receipts) when its CreateDate lies inside the lookup window,
//      and an UNOBSERVED aggregate otherwise.
// The created principal joins its event by CreateDate (±5 s): the record's stable id is a fact and a citation,
// the fingerprint keys on the caller and the creation eventID so a later join or deletion never re-keys it.
const RULE_ID = "V-003";
const VERSION = "1.0";
const IAM_SOURCE = "iam.amazonaws.com";
const CREATE_DATE_TOLERANCE_MS = 5_000;
// collectors/aws/cloudtrail-events.ts eventWindow: 25 h ending now-15 min (pinned by V-003.test.ts).
export const LOOKUP_WINDOW_HOURS = 25;
export const LOOKUP_LAG_MINUTES = 15;
// AWS-owned ARNs stay literal in requests and material (normalise/events.ts, normalise/kinds.ts).
const ADMIN_POLICY_ARNS: ReadonlySet<string> = new Set([
  "arn:aws:iam::aws:policy/AdministratorAccess",
  "arn:aws:iam::aws:policy/IAMFullAccess",
]);
const AWS_OWNED_ARN = /^arn:[a-z-]+:iam::aws:policy\//;
const MAX_CITED_RECORDS = 50;

export const CODES = {
  new_user: "NEW_USER_BY_NON_DEPLOYER",
  new_role: "NEW_ROLE_BY_NON_DEPLOYER",
  chain: "USER_CHAIN",
  chain_unobserved: "USER_CHAIN_UNOBSERVED",
  policy_version: "POLICY_DEFAULT_VERSION",
  policy_version_unobserved: "POLICY_DEFAULT_VERSION_UNOBSERVED",
  unwitnessed: "PRINCIPAL_UNWITNESSED",
  unwitnessed_unobserved: "PRINCIPAL_UNWITNESSED_UNOBSERVED",
  // The install's own role (ctx.run.self_principals_h, run/self.ts): the same two clauses, at INFO on their own titles.
  install_principal: "INSTALL_PRINCIPAL",
  install_unwitnessed: "INSTALL_PRINCIPAL_UNWITNESSED",
  // A role under /aws-service-role/: only its AWS service can assume it and AWS owns its policy. Creating one is what
  // enabling a service does; it is on the record at INFO, never a CRITICAL persistence signal.
  service_linked_role: "SERVICE_LINKED_ROLE_CREATED",
  // Intelligence: a stack call handing CloudFormation a deployer role, by a principal that is not itself the pipeline.
  deployer_role_passed: "DEPLOYER_ROLE_PASSED",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  new_user: "IAM user created",
  new_role: "IAM role created",
  service_role_context: "IAM role created with service-only trust",
  service_role_cleanup: "Service-trust role deleted using its creating credentials",
  privileged_role_deleted: "A role with observed privilege evidence was deleted",
  chain: "IAM user privileged or credentialed within 15 minutes of creation",
  chain_unobserved: "IAM user changed within 15 minutes of creation: privilege unobserved",
  policy_version: "Default policy version changed on an attached policy",
  install_policy_version: "CloudFormation installed the signed Warden policy document",
  policy_version_unobserved: "Default policy version changed: policy attachment unobserved",
  unwitnessed: "IAM principal new since baseline with no creation event witnessed",
  unwitnessed_unobserved: "IAM principals new since baseline whose creation the lookup window cannot witness",
  install_principal: "IAM role of the Warden install created",
  install_unwitnessed: "IAM role of the Warden install new since baseline",
  service_linked_role: "Service-linked role created for an AWS service",
  deployer_role_passed: "Deployer role passed to CloudFormation",
} as const;

// Coverage notes name the slice that could not decide (plain text, no underscores: model/finding CoverageNote).
export const NOTES = {
  group: "group privilege unobserved (no joined administrator grant for the added group)",
  attach: "attached policy unobserved (not in iam snapshot)",
  inline: "inline policy unobserved (user record not joined)",
  target: "target user unobserved (userName absent from the request)",
  policy: "policy attachment unobserved (not in iam snapshot)",
  window: "creation outside the 25 h lookup window",
  lookup: "creation lookup not OK (cloudtrail-events, C2, C3)",
} as const;

const CREATE_FIELDS = ["event_name", "time", "principal.is_deployer", "principal.type"];
const PASS_FIELDS = ["event_name", "time", "principal.type", "deployer_via", "request"];
const STEP_FIELDS = ["event_name", "time", "request"];
const RECORD_FIELDS = ["material.CreateDate"];
const SERVICE_LINKED_FIELDS = ["material.AssumeRolePolicyDocument", "material.CreateDate", "material.RoleClass"];
const INLINE_FIELDS = ["material.CreateDate", "material.UserPolicyList"];
const POLICY_FIELDS = [
  "material.AttachmentCount",
  "material.PermissionsBoundaryUsageCount",
  "material.DefaultVersionId",
];
const POLICY_DOC_FIELDS = ["material.DefaultVersionId", "material.PolicyVersionList"];

const UserMaterial = z.looseObject({
  CreateDate: z.string().optional(),
  UserPolicyList: listOf(z.looseObject({ PolicyDocument: z.unknown().optional() }).catch({})),
});
const PolicyMaterial = z.looseObject({
  Arn: z.string().optional(),
  Arn_h: z.string().optional(),
  AttachmentCount: z.number().int().optional(),
  PermissionsBoundaryUsageCount: z.number().int().optional(),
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

function createDateMs(record: EvidenceRecord): number | undefined {
  const m = UserMaterial.safeParse(record.material);
  if (!m.success || m.data.CreateDate === undefined) return undefined;
  const t = Date.parse(m.data.CreateDate);
  return Number.isNaN(t) ? undefined : t;
}

function defaultDocument(record: EvidenceRecord): unknown {
  const m = PolicyMaterial.safeParse(record.material);
  if (!m.success) return undefined;
  const list = m.data.PolicyVersionList;
  const flagged = list.find((v) => v.IsDefaultVersion === true);
  const named = list.find((v) => v.VersionId !== undefined && v.VersionId === m.data.DefaultVersionId);
  return (flagged ?? named)?.Document;
}

function attachedCounts(record: EvidenceRecord): { attachments: number; boundaries: number } {
  const m = PolicyMaterial.safeParse(record.material);
  return {
    attachments: m.success ? (m.data.AttachmentCount ?? 0) : 0,
    boundaries: m.success ? (m.data.PermissionsBoundaryUsageCount ?? 0) : 0,
  };
}

// ---- events ----

function succeeded(e: EventRecord): boolean {
  return e.event_source === IAM_SOURCE && e.error_code === undefined && !e.read_only;
}

function byTime(a: EventRecord, b: EventRecord): number {
  return a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function requestString(e: EventRecord, key: string): string | undefined {
  const v = e.request[key];
  return typeof v === "string" ? v : undefined;
}

// The created principal's record: same account, CreateDate within tolerance of the event, one closest match. A change
// check reads no IAM, so it joins on the held full run's read: a principal made before that run is there.
function joinCreated(ctx: RuleCtx, kind: "iam.user" | "iam.role", e: EventRecord): EvidenceRecord | undefined {
  const own = joinIn(ctx.snapshot, kind, e);
  return own !== undefined || ctx.held === undefined ? own : joinIn(ctx.held.snapshot, kind, e);
}

function joinIn(snapshot: Snapshot, kind: "iam.user" | "iam.role", e: EventRecord): EvidenceRecord | undefined {
  // New events name the immutable AWS identity in the creation response. A time match must never link a different
  // role to that creation, including a replacement with the same or a similar name.
  const exact = kind === "iam.role" ? requestString(e, "role.roleId_h") : undefined;
  if (exact !== undefined)
    return snapshot.byKind(kind).find((r) => r.source.account === e.account && r.resource.stable_id_h === exact);
  const t = Date.parse(e.time);
  let best: EvidenceRecord | undefined;
  let bestDelta = Number.POSITIVE_INFINITY;
  let tied = false;
  for (const record of snapshot.byKind(kind)) {
    if (record.source.account !== e.account) continue;
    const created = createDateMs(record);
    if (created === undefined) continue;
    const delta = Math.abs(created - t);
    if (delta > CREATE_DATE_TOLERANCE_MS) continue;
    if (delta < bestDelta) {
      best = record;
      bestDelta = delta;
      tied = false;
    } else if (delta === bestDelta) tied = true;
  }
  return tied ? undefined : best;
}

// A customer policy: by this run's handle in its own read, by the keyed ARN in a held read (another run's handles). A
// held customer policy is the last full scan's and may since be attached or made admin: it is joined only when `harm`
// says it does harm, and is otherwise as unread.
function joinPolicy(
  ctx: RuleCtx,
  e: EventRecord,
  harm: (policy: EvidenceRecord) => boolean,
): EvidenceRecord | undefined {
  const policyArn = requestString(e, "policyArn");
  if (policyArn === undefined) return undefined;
  const byArn = AWS_OWNED_ARN.test(policyArn);
  const arnH = requestString(e, "policyArn_h");
  // An hourly run joins the policy against the newest full run's state: a policy is older than the hour.
  const state = stateSnapshot(ctx);
  const own = state === ctx.snapshot;
  const matches = state.byKind("iam.policy").filter((r) => {
    if (r.source.account !== e.account) return false;
    const m = PolicyMaterial.safeParse(r.material).data;
    if (byArn) return m?.Arn === policyArn;
    return own ? r.resource.handle === policyArn : arnH !== undefined && m?.Arn_h === arnH;
  });
  const policy = matches.length === 1 ? matches[0] : undefined;
  return policy === undefined || own || byArn || harm(policy) ? policy : undefined;
}

interface Chain {
  // Cited step events: every decided-true and every undecided step; a decided-false step (a non-admin
  // attachment) is not part of the chain.
  steps: EventRecord[];
  decided: number;
  undecided: number;
  target_known: boolean;
  attach_admin: boolean;
  attach_unobserved: boolean;
  inline_star: boolean;
  inline_unobserved: boolean;
  group_add: boolean;
  groupGrants: Doc[];
  groupUnobserved: boolean;
  access_key: boolean;
  credential_h?: KeyedHash;
  login_profile: boolean;
  seconds: number;
  policies: EvidenceRecord[];
}

type StepOutcome = "decided" | "undecided" | "skip";

function chainOf(ctx: RuleCtx, create: EventRecord, events: readonly EventRecord[], user?: EvidenceRecord): Chain {
  const target = requestString(create, "userName");
  const c: Chain = {
    steps: [],
    decided: 0,
    undecided: 0,
    target_known: target !== undefined,
    attach_admin: false,
    attach_unobserved: false,
    inline_star: false,
    inline_unobserved: false,
    group_add: false,
    groupGrants: [],
    groupUnobserved: false,
    access_key: false,
    login_profile: false,
    seconds: 0,
    policies: [],
  };
  if (target === undefined) return c;
  const start = Date.parse(create.time);
  let inherited: Doc[] | undefined;
  // The window, the account, success and "same user" are the order clause's (src/rules/clauses/V-003.ts), read off the
  // same TrailView the verifier re-proves; which steps count is this rule's judgement below.
  const createView = trailViewOfRecord(create);
  for (const s of events) {
    if (!chainStep(createView, trailViewOfRecord(s))) continue;
    const offset = Date.parse(s.time) - start;
    let outcome: StepOutcome = "skip";
    switch (s.event_name) {
      case "AttachUserPolicy": {
        const arn = requestString(s, "policyArn");
        if (arn !== undefined && ADMIN_POLICY_ARNS.has(arn)) {
          c.attach_admin = true;
          outcome = "decided";
        } else {
          // A resolved non-admin attachment is a decided-false step and stays out of the chain; an attachment the
          // snapshot does not carry (any other AWS-owned ARN included) is undecided.
          const policy = joinPolicy(ctx, s, (p) => grantsAdmin(statementsOf(defaultDocument(p)), p.source.account));
          if (policy === undefined) {
            c.attach_unobserved = true;
            outcome = "undecided";
          } else if (grantsAdmin(statementsOf(defaultDocument(policy)), policy.source.account)) {
            c.attach_admin = true;
            c.policies.push(policy);
            outcome = "decided";
          }
        }
        break;
      }
      case "PutUserPolicy": {
        const m = user === undefined ? undefined : UserMaterial.safeParse(user.material);
        const inline = m?.success === true ? m.data.UserPolicyList : null;
        const written = inline?.flatMap((p) => statementsOf(p.PolicyDocument)) ?? [];
        if (user !== undefined && grantsAdmin(written, user.source.account)) {
          c.inline_star = true;
          outcome = "decided";
        } else if (inline === null || inline.some((p) => p.PolicyDocument === undefined)) {
          c.inline_unobserved = true;
          outcome = "undecided";
        }
        break;
      }
      case "AddUserToGroup": {
        c.group_add = true;
        const group = requestString(s, "groupName_h");
        if (group !== undefined && user !== undefined && inherited === undefined && !heldRecord(ctx, user)) {
          const principal = principalOf(ctx, ctx.facts.reach.iamIndex(), user);
          if (principal !== null) {
            const profile = profileOf(principal, "all");
            inherited = [
              ...profile.admin_managed,
              ...profile.wildcard_admin,
              ...profile.notaction_admin,
              ...profile.iam_all,
            ];
          }
        }
        const grants =
          group === undefined ? [] : (inherited?.filter((d) => d.via?.record.material.GroupName_h === group) ?? []);
        if (grants.length > 0) {
          c.groupGrants.push(...grants);
          outcome = "decided";
        } else {
          c.groupUnobserved = true;
          outcome = "undecided";
        }
        break;
      }
      case "CreateAccessKey":
        c.access_key = true;
        if (s.response_ref !== undefined) c.credential_h = s.response_ref.access_key_h;
        outcome = "decided";
        break;
      case "CreateLoginProfile":
        c.login_profile = true;
        outcome = "decided";
        break;
      default:
        break;
    }
    if (outcome === "skip") continue;
    c.steps.push(s);
    if (outcome === "decided") c.decided += 1;
    else c.undecided += 1;
    c.seconds = Math.max(c.seconds, Math.round(offset / 1000));
  }
  return c;
}

function chainDecided(c: Chain): boolean {
  return c.attach_admin || c.inline_star || c.groupGrants.length > 0 || c.access_key || c.login_profile;
}

function chainUnobserved(c: Chain): boolean {
  return c.attach_unobserved || c.inline_unobserved || c.groupUnobserved || !c.target_known;
}

function chainNotes(c: Chain): string[] {
  const out: string[] = [];
  if (!c.target_known) out.push(NOTES.target);
  if (c.groupUnobserved) out.push(NOTES.group);
  if (c.attach_unobserved) out.push(NOTES.attach);
  if (c.inline_unobserved) out.push(NOTES.inline);
  return out;
}

// ---- findings ----

const major = (): number => ruleMajor(VERSION);

function eventKeys(principalH: KeyedHash, tid: Tid): string[] {
  return [`principal:${principalH}`, `event:${tid}`];
}

function recordKeys(eid: Eid): string[] {
  return [`record:${eid}`];
}

function aggregateKeys(account: AccountId, kind: string): string[] {
  return [`unwitnessed:${account}:${kind}`];
}

// No record: the creation event's own resource names the principal.
function createdResource(e: EventRecord): FindingResource[] {
  const type = e.event_name === "CreateUser" ? "AWS::IAM::User" : "AWS::IAM::Role";
  const r = e.resources.find((x) => x.type === type);
  return r === undefined ? [] : [{ handle: r.handle, type, asset_class: "identity" }];
}

// A record joined from the held state carries the held run's handle: the creation event's own resource names it.
function namedResource(ctx: RuleCtx, e: EventRecord, record: EvidenceRecord | undefined): FindingResource[] {
  if (record === undefined || heldRecord(ctx, record)) return createdResource(e);
  return [resourceOf(record)];
}

function heldRecord(ctx: RuleCtx, record: EvidenceRecord): boolean {
  return ctx.held !== undefined && ctx.snapshot.byEid(record.eid) !== record;
}

// A held policy is named by the call's own handle for it; an AWS-owned ARN stays literal and is no handle.
function policyResource(ctx: RuleCtx, e: EventRecord, policy: EvidenceRecord | undefined): FindingResource[] {
  if (policy === undefined) return [];
  if (!heldRecord(ctx, policy)) return [resourceOf(policy)];
  const arn = requestString(e, "policyArn");
  if (arn === undefined || AWS_OWNED_ARN.test(arn)) return [];
  return [{ handle: arn as FindingResource["handle"], type: policy.resource.type, asset_class: policy.asset_class }];
}

function callerResource(e: EventRecord): FindingResource {
  return { handle: e.principal.handle, type: e.principal.type, asset_class: "identity" };
}

function byRef(a: EvidenceCitation, b: EvidenceCitation): number {
  return a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0;
}

interface Emit {
  code: Code;
  title: string;
  // The normal floor is Critical. Identity and cleanup context can stay informational.
  floor?: Sev;
  mode: "log" | "diff";
  conditionKeys: string[];
  account: AccountId;
  anchor: EvidenceCitation;
  rest: EvidenceCitation[];
  resources: FindingResource[];
  facts: Facts;
  attck: string[];
  external: VerifiedFact<boolean>;
  notes: string[];
  unobserved: boolean;
}

function emit(rule: Rule, ctx: RuleCtx, spec: Emit): Finding {
  const prov = citationProvenance(ctx, [spec.anchor, ...spec.rest], RULE_ID);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor ?? "critical",
    ceiling: spec.facts.install_own === true ? "info" : rule.band[1],
    band: rule.band,
    externalPrincipal: spec.external,
    basis: [verified("ownership", `identity_change:${spec.code}`, spec.facts.by_deployer === true, prov)],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: spec.mode,
    title: spec.title,
    floor: graded.floor,
    ceiling: graded.ceiling,
    account: spec.account,
    region: "global",
    resources: spec.resources,
    evidence: [spec.anchor, ...[...spec.rest].sort(byRef)],
    facts: { ...spec.facts, code: spec.code },
    attack: { attck: spec.attck, sources: [...rule.sources] },
    exposure: graded.exposure,
    ...(spec.notes.length > 0 ? { coverage_note: spec.notes.join("; ") } : {}),
  });
  return spec.unobserved ? { ...f, state: "UNOBSERVED" } : f;
}

// The ARN binds the account and path. A scan without a joined record must prove the same pair from
// the creation request. Only older snapshots lack the role map and use the single hub boundary.
// Both names are free to take before the install takes them, so they are not proof alone: every role of the install is
// CloudFormation's to create, and none holds administrator. A role that wears the names and fails either `imitates`.
function installPrincipal(
  ctx: RuleCtx,
  source: EvidenceRecord | EventRecord,
  create?: EventRecord,
  role?: RoleContext,
): InstallMatch {
  const named = namedPrincipal(ctx, source);
  if (!named.own) return named;
  const foreign =
    (create !== undefined && create.invoked_by !== CLOUDFORMATION) ||
    role?.grant !== undefined ||
    ("material" in source && holdsAdministrator(ctx, source));
  return foreign ? { ...named, own: false, imitates: true } : named;
}

interface InstallMatch {
  own: boolean;
  boundary_matched?: boolean;
  imitates?: boolean;
}

// The role's own grants, whatever its boundary says: whoever made the role may have written the boundary too.
function holdsAdministrator(ctx: RuleCtx, record: EvidenceRecord): boolean {
  const p = principalOf(ctx, ctx.facts.reach.iamIndex(), record);
  if (p === null) return false;
  return (
    p.docs.some((d) => d.statements.some((s) => isWildcardAdmin(s) || isNotActionAdmin(s))) ||
    administratorGrants(profileOf(p, "all")).length > 0
  );
}

function namedPrincipal(ctx: RuleCtx, source: EvidenceRecord | EventRecord): InstallMatch {
  const joined = "material" in source;
  const arnH = joined ? source.material.Arn_h : source.request["role.arn_h"];
  if (typeof arnH !== "string" || !isVerifiedTrue(ctx.facts.ownership.isOwnPrincipalHash(arnH as KeyedHash))) {
    return joined ? { own: false } : { own: false, boundary_matched: false };
  }
  const boundary = joined
    ? (source.material.PermissionsBoundary as { PermissionsBoundaryArn_h?: unknown } | undefined)
        ?.PermissionsBoundaryArn_h
    : source.request.permissionsBoundary_h;
  const expected = ctx.run.self_boundaries_h;
  if (joined && expected === undefined && boundary === undefined) return { own: true };
  const matched =
    typeof boundary === "string" &&
    (joined && expected === undefined
      ? boundary === ctx.run.self_boundary_h
      : expected?.[arnH]?.includes(boundary) === true);
  return { own: matched, boundary_matched: matched };
}

// The class alone is a path, and a path is the caller's to choose wherever IAM lets them.
const TrustTree = z.looseObject({
  Statement: z
    .array(
      z.looseObject({
        Effect: z.string().optional(),
        Principal: z
          .looseObject({
            Any: z.boolean().optional(),
            AWS: z.array(z.unknown()).optional(),
            Service: z.array(z.unknown()).optional(),
            Federated: z.array(z.unknown()).optional(),
          })
          .optional(),
      }),
    )
    .default([]),
});

function trustServicesOnly(record: EvidenceRecord): boolean {
  const doc = TrustTree.safeParse(record.material.AssumeRolePolicyDocument);
  if (!doc.success) return false;
  const allow = doc.data.Statement.filter((st) => st.Effect === "Allow");
  return (
    allow.length > 0 &&
    allow.every((st) => {
      const p = st.Principal;
      return (
        p !== undefined &&
        p.Any !== true &&
        (p.AWS ?? []).length === 0 &&
        (p.Federated ?? []).length === 0 &&
        (p.Service ?? []).length > 0
      );
    })
  );
}

// Name forms: the normaliser records a created principal's name form beside its handle when the name is not plain.
const PRINCIPAL_FLOOR: Sev = "critical";
const CLOUDFORMATION = "cloudformation.amazonaws.com";
export const FLOOR_RAISING_FORMS: ReadonlySet<string> = new Set(["reserved_lookalike", "mimics_existing"]);

const NAME_FORM_KEY = { CreateUser: "userName.form", CreateRole: "roleName.form" } as const;
const SEVERITIES: readonly Sev[] = ["info", "low", "medium", "high", "critical"];

export function createdNameForm(e: EventRecord): string | undefined {
  const key = e.event_name === "CreateUser" ? NAME_FORM_KEY.CreateUser : NAME_FORM_KEY.CreateRole;
  const form = e.request[key];
  return typeof form === "string" ? form : undefined;
}

function raisedOneStep(sev: Sev): Sev {
  return SEVERITIES[Math.min(SEVERITIES.indexOf(sev) + 1, SEVERITIES.length - 1)] as Sev;
}

// The creation event's cited fields, with the name form when the normaliser recorded one.
function createFields(e: EventRecord): string[] {
  const key = e.event_name === "CreateUser" ? NAME_FORM_KEY.CreateUser : NAME_FORM_KEY.CreateRole;
  return e.request[key] === undefined ? CREATE_FIELDS : [...CREATE_FIELDS, `request.${key}`];
}

function principalFinding(
  rule: Rule,
  ctx: RuleCtx,
  create: EventRecord,
  record: EvidenceRecord | undefined,
  chain: Chain | undefined,
  role?: RoleContext,
): Finding | null {
  const user = create.event_name === "CreateUser";
  const nonDeployer = !create.principal.is_deployer;
  const decided = chain !== undefined && chainDecided(chain);
  const undecided = chain !== undefined && chainUnobserved(chain);
  // A write without a readable grant is insufficient evidence of deployer privilege.
  const tier = role?.privilege?.tier;
  const deployerPrivileged =
    !user && !nonDeployer && (role?.grant !== undefined || tier === "admin" || tier === "privesc" || tier === "funds");
  if (!decided && !nonDeployer && !undecided && !deployerPrivileged) return null;
  const judged = !user && nonDeployer && !decided && !undecided;
  // Both scan profiles check a known name against the creation request when no IAM record joins.
  // Only change checks defer other service-created roles until the full scan can read their class.
  const unjoined = judged && record === undefined;
  const knownName =
    unjoined &&
    create.lineage?.role_h !== undefined &&
    ctx.run.self_role_names_h?.includes(create.lineage.role_h) === true;
  if (
    unjoined &&
    ctx.held !== undefined &&
    !knownName &&
    create.invoked_by !== undefined &&
    create.invoked_by !== CLOUDFORMATION
  )
    return null;
  const own: InstallMatch = knownName
    ? installPrincipal(ctx, create, create, role)
    : judged && record !== undefined
      ? installPrincipal(ctx, record, create, role)
      : { own: false };
  const serviceLinked =
    !user &&
    nonDeployer &&
    !decided &&
    !undecided &&
    !own.own &&
    record !== undefined &&
    record.material.RoleClass === "service_linked" &&
    trustServicesOnly(record);
  const code: Code = decided
    ? CODES.chain
    : nonDeployer || deployerPrivileged
      ? user
        ? CODES.new_user
        : own.own
          ? CODES.install_principal
          : serviceLinked
            ? CODES.service_linked_role
            : CODES.new_role
      : CODES.chain_unobserved;
  const usualTitle = decided
    ? TITLES.chain
    : nonDeployer || deployerPrivileged
      ? user
        ? TITLES.new_user
        : own.own
          ? TITLES.install_principal
          : serviceLinked
            ? TITLES.service_linked_role
            : TITLES.new_role
      : TITLES.chain_unobserved;
  const facts: Facts = {
    principal_h: create.principal.arn_h,
    principal_type: create.principal.type,
    by_deployer: create.principal.is_deployer,
    target_kind: user ? "user" : "role",
    record_joined: record !== undefined,
    ...lastCallOf([create, ...(chain?.steps ?? [])]),
  };
  if (record !== undefined) facts.target_h = record.resource.stable_id_h;
  if (own.own) facts.install_principal = true;
  if (serviceLinked) {
    facts.service_linked = true;
    facts.trust_services_only = true;
  }
  if (own.boundary_matched !== undefined) facts.self_boundary_matched = own.boundary_matched;
  // The install's own role and a service-linked role are named by the install and by AWS: their floor stays.
  const form = createdNameForm(create);
  if (form !== undefined) facts.name_form = form;
  const raised = form !== undefined && FLOOR_RAISING_FORMS.has(form) && !own.own && !serviceLinked;
  if (raised) facts.name_form_raised = true;
  const context = code === CODES.new_role ? role : undefined;
  const contextOnly =
    own.boundary_matched !== false &&
    own.imitates !== true &&
    context?.service === true &&
    !context.risky &&
    context.quiet &&
    !raised &&
    create.principal.in_org &&
    create.principal.account === create.account;
  const title =
    context?.riskRetired === true
      ? TITLES.privileged_role_deleted
      : contextOnly
        ? context.sameSessionCleanup
          ? TITLES.service_role_cleanup
          : TITLES.service_role_context
        : usualTitle;
  const rest: EvidenceCitation[] = [];
  const attck = contextOnly ? [] : decided || context?.risky === true ? ["T1136.003", "T1098"] : ["T1136.003"];
  if (chain !== undefined) {
    facts.chain_steps = chain.decided;
    facts.undecided_steps = chain.undecided;
    facts.attach_admin = chain.attach_admin;
    facts.inline_star = chain.inline_star;
    facts.group_add = chain.group_add;
    facts.access_key = chain.access_key;
    facts.login_profile = chain.login_profile;
    facts.chain_seconds = chain.seconds;
    if (chain.group_add) facts.group_admin = chain.groupGrants.length > 0 ? true : "unobserved";
    for (const grant of chain.groupGrants) {
      const group = grant.via?.record;
      if (group !== undefined && !rest.some((c) => c.ref === group.eid))
        rest.push(
          cite(group, ["material.GroupName_h", "material.GroupPolicyList", "material.AttachedManagedPolicies"]),
        );
      if (grant.record !== group && !rest.some((c) => c.ref === grant.record.eid))
        rest.push(cite(grant.record, grant.fields));
    }
    if (chain.attach_unobserved) facts.attach_unobserved = true;
    if (chain.inline_unobserved) facts.inline_unobserved = true;
    if (chain.credential_h !== undefined) facts.credential_h = chain.credential_h;
    rest.push(...chain.steps.map((s) => citeEvent(s, STEP_FIELDS)));
    for (const p of chain.policies) if (!rest.some((c) => c.ref === p.eid)) rest.push(cite(p, POLICY_DOC_FIELDS));
  }
  if (context !== undefined) {
    Object.assign(facts, context.facts);
    if (contextOnly) facts.condition = true;
    if (context.grant !== undefined) rest.push(citeEvent(context.grant, STEP_FIELDS));
    if (context.policyChange !== undefined) rest.push(citeEvent(context.policyChange, STEP_FIELDS));
    if (context.profile !== undefined) rest.push(citeEvent(context.profile, STEP_FIELDS));
    if (context.trustChange !== undefined) rest.push(citeEvent(context.trustChange, STEP_FIELDS));
    if (context.use !== undefined)
      rest.push(citeEvent(context.use, ["event_name", "time", "request.roleUse.issuerId_h"]));
    if (context.deletion !== undefined) rest.push(citeEvent(context.deletion, STEP_FIELDS));
    Object.assign(
      facts,
      lastCallOf([
        create,
        ...[context.grant, context.use, context.trustChange, context.policyChange, context.profile].filter(
          (e) => e !== undefined,
        ),
      ]),
    );
    for (const doc of context.privilege?.docs ?? [])
      if (doc.record.eid !== record?.eid && !rest.some((c) => c.ref === doc.record.eid))
        rest.push(cite(doc.record, doc.fields));
  }
  if (record !== undefined)
    rest.push(
      cite(
        record,
        context === undefined
          ? chain?.groupGrants.length
            ? [...INLINE_FIELDS, "material.GroupList_h", "material.PermissionsBoundary"]
            : chain?.inline_star === true
              ? INLINE_FIELDS
              : serviceLinked
                ? SERVICE_LINKED_FIELDS
                : RECORD_FIELDS
          : [
              ...SERVICE_LINKED_FIELDS,
              "material.AttachedManagedPolicies",
              "material.RolePolicyList",
              "material.PermissionsBoundary",
              "volatile.RoleIdentityPoliciesEmpty",
              "volatile.RoleLastUsed",
              "volatile.RoleLastUseEmpty",
            ],
      ),
    );
  const fields = [...createFields(create)];
  if (knownName) {
    fields.push("lineage.role_h");
    if (create.request["role.arn_h"] !== undefined) fields.push("request.role.arn_h");
    if (create.request.permissionsBoundary_h !== undefined) fields.push("request.permissionsBoundary_h");
  }
  if (context !== undefined) {
    fields.push("request.role.roleId_h");
    if (context.facts.role_service_trust_at_creation === true) fields.push("request.role.serviceOnlyAtCreation");
  }
  return emit(rule, ctx, {
    code,
    title,
    ...(own.own || serviceLinked || contextOnly
      ? { floor: "info" as Sev }
      : deployerPrivileged
        ? { floor: "high" as Sev }
        : raised
          ? { floor: raisedOneStep(PRINCIPAL_FLOOR) }
          : {}),
    mode: "log",
    conditionKeys: eventKeys(create.principal.arn_h, create.tid),
    account: create.account,
    anchor: citeEvent(create, fields),
    rest,
    resources: [callerResource(create), ...namedResource(ctx, create, record)],
    facts: deployerPrivileged ? { ...facts, deployer_privileged: true } : facts,
    attck,
    external: ctx.facts.ownership.callerOutsideOrg(create),
    notes: chain === undefined ? [] : chainNotes(chain),
    unobserved: !decided && !nonDeployer && !deployerPrivileged,
  });
}

function policyVersionFinding(rule: Rule, ctx: RuleCtx, e: EventRecord): Finding | null {
  const target = requestString(e, "policyArn_h");
  const released = target && ctx.run.self_policy_documents_h?.[target];
  // Candidate status only tightens the check. Neither a deployer nor a detached
  // policy is an exception for a change to an installation boundary or grant.
  const candidate = e.request["policyVersion.installTarget"] === true || !!released;
  if ((!candidate && e.principal.is_deployer) || ownFuseRotation(e, ctx.run.hub_account)) return null;
  if (e.event_name === "CreatePolicyVersion" && e.request.setAsDefault !== true) return null;
  const policy = joinPolicy(ctx, e, (p) => {
    const counts = attachedCounts(p);
    return counts.attachments > 0 || counts.boundaries > 0;
  });
  const facts: Facts = {
    principal_h: e.principal.arn_h,
    principal_type: e.principal.type,
    by_deployer: e.principal.is_deployer,
    event_name: e.event_name,
    policy_joined: policy !== undefined,
    ...lastCallOf([e]),
  };
  const rest: EvidenceCitation[] = [];
  let attached = false;
  if (policy !== undefined) {
    const counts = attachedCounts(policy);
    attached = counts.attachments > 0 || counts.boundaries > 0;
    if (!attached && !candidate) return null;
    facts.policy_h = policy.resource.stable_id_h;
    facts.attachment_count = counts.attachments;
    facts.boundary_usage_count = counts.boundaries;
    facts.default_grants_all = grantsFullAdmin(statementsOf(defaultDocument(policy)), policy.source.account);
    rest.push(
      cite(policy, candidate ? [...POLICY_DOC_FIELDS, "volatile.default_document_h", "material.Arn_h"] : POLICY_FIELDS),
    );
  }
  const version = requestString(e, "policyVersion.id");
  // CloudTrail holds the whole document that was written. The install's own change is CloudFormation writing exactly the
  // signed one as the default. A change check reads no IAM, so that is its proof; whatever changes the default later is
  // its own event, and is judged. A full scan reads IAM too and must also find that version and that very document live.
  const expected = released ? released.find((h) => h === e.request["policyVersion.document_h"]) : undefined;
  const wroteSigned =
    !!expected &&
    !!version &&
    e.event_name === "CreatePolicyVersion" &&
    e.account === ctx.run.hub_account &&
    e.principal.account === ctx.run.hub_account &&
    e.invoked_by === CLOUDFORMATION;
  const own =
    wroteSigned &&
    (ctx.run.profile === "log" ||
      (policy !== undefined &&
        policy.collector_run_id === ctx.run.run_id &&
        Date.parse(policy.observed_at) >= Date.parse(e.time) &&
        policy.material.Arn_h === target &&
        policy.material.IamJoinAmbiguous !== true &&
        policy.material.DefaultVersionId === version &&
        policy.volatile.default_document_h === expected));
  if (own) facts.install_own = true;
  return emit(rule, ctx, {
    ...(own ? { floor: "info" } : {}),
    code: attached || own ? CODES.policy_version : CODES.policy_version_unobserved,
    title: own ? TITLES.install_policy_version : attached ? TITLES.policy_version : TITLES.policy_version_unobserved,
    mode: "log",
    conditionKeys: eventKeys(e.principal.arn_h, e.tid),
    account: e.account,
    anchor: citeEvent(e, STEP_FIELDS),
    rest,
    resources: [callerResource(e), ...policyResource(ctx, e, policy)],
    facts,
    attck: ["T1098"],
    external: ctx.facts.ownership.callerOutsideOrg(e),
    notes: attached || own ? [] : [NOTES.policy],
    unobserved: !attached && !own,
  });
}

// Clause 5: DEPLOYER_ROLE_PASSED, HIGH, keyed on the caller and the call.
function deployerPassFinding(rule: Rule, ctx: RuleCtx, e: EventRecord): Finding | null {
  const d = ctx.run.self_deploy;
  const passedInstall =
    d &&
    e.error_code === undefined &&
    e.account === ctx.run.hub_account &&
    ((e.event_source === CLOUDFORMATION && e.request.roleARN_h === d.role_h) ||
      (e.event_source === IAM_SOURCE &&
        e.event_name === "PassRole" &&
        e.request["deployWindow.passedRole_h"] === d.role_h));
  const opener =
    passedInstall &&
    e.principal.type === "AssumedRole" &&
    e.principal.account === e.account &&
    e.principal.session_issuer_type === "Role" &&
    e.principal.session_issuer_h &&
    d.openers_h.includes(e.principal.session_issuer_h);
  // The install's role is protected even if the customer has no deployer patterns.
  // This additional check never overrides a pass the general rule already reports.
  if ((!passedInstall || opener) && !passesDeployerRole(e)) return null;
  return emit(rule, ctx, {
    code: CODES.deployer_role_passed,
    title: TITLES.deployer_role_passed,
    floor: "high",
    mode: "log",
    conditionKeys: eventKeys(e.principal.arn_h, e.tid),
    account: e.account,
    anchor: citeEvent(e, PASS_FIELDS),
    rest: [],
    resources: [callerResource(e)],
    facts: {
      principal_h: e.principal.arn_h,
      principal_type: e.principal.type,
      by_deployer: e.principal.is_deployer,
      caller_deployer_via: e.deployer_via ?? "none",
      event_name: e.event_name,
      ...lastCallOf([e]),
    },
    attck: ["T1098"],
    external: ctx.facts.ownership.callerOutsideOrg(e),
    notes: [],
    unobserved: false,
  });
}

// An absence claim needs the account's identity lookup OK in the global region, the iam scope OK, and PASS.
function lookupObservable(ctx: RuleCtx, account: AccountId, kind: "iam.user" | "iam.role"): boolean {
  const events: ScopeRef = { account, region: GLOBAL_REGION };
  const iam: ScopeRef = { account, region: "global" };
  return (
    ctx.coverage.needStatus("ev:identity", events) === "OK" &&
    ctx.coverage.needStatus(kind, iam) === "OK" &&
    ctx.coverage.controlStatus("C2", events) === "PASS" &&
    ctx.coverage.controlStatus("C3", iam) === "PASS"
  );
}

function lookupWindow(ctx: RuleCtx): { from: number; to: number } {
  const now = Date.parse(ctx.clock.now);
  const to = now - LOOKUP_LAG_MINUTES * 60_000;
  return { from: to - LOOKUP_WINDOW_HOURS * 3_600_000, to };
}

function diffFindings(rule: Rule, ctx: RuleCtx, explained: ReadonlySet<Eid>): Finding[] {
  if (ctx.run.bootstrap || ctx.run.baseline_status === "NONE") return [];
  const out: Finding[] = [];
  const window = lookupWindow(ctx);
  for (const kind of ["iam.user", "iam.role"] as const) {
    const target = kind === "iam.user" ? "user" : "role";
    const pending = new Map<AccountId, { records: EvidenceRecord[]; outside: number; lookup: number }>();
    const fresh = ctx.snapshot
      .byKind(kind)
      .filter((r) => ctx.diff.byEid(r.eid)?.kind === "NEW" && !explained.has(r.eid))
      .sort((a, b) => (a.eid < b.eid ? -1 : 1));
    for (const record of fresh) {
      const account = record.source.account;
      const created = createDateMs(record);
      const inWindow = created !== undefined && created >= window.from && created <= window.to;
      if (inWindow && lookupObservable(ctx, account, kind)) {
        const own = kind === "iam.role" ? installPrincipal(ctx, record) : { own: false };
        out.push(
          emit(rule, ctx, {
            code: own.own ? CODES.install_unwitnessed : CODES.unwitnessed,
            title: own.own ? TITLES.install_unwitnessed : TITLES.unwitnessed,
            ...(own.own ? { floor: "info" as Sev } : {}),
            mode: "diff",
            conditionKeys: recordKeys(record.eid),
            account,
            anchor: cite(record, RECORD_FIELDS),
            rest: [],
            resources: [resourceOf(record)],
            facts: {
              absence_based: true,
              target_kind: target,
              target_h: record.resource.stable_id_h,
              ...(own.own ? { install_principal: true } : {}),
              ...(own.boundary_matched === undefined ? {} : { self_boundary_matched: own.boundary_matched }),
            },
            attck: ["T1136.003"],
            external: ctx.facts.reach.externalPrincipal(false, record.kind, record.observed_at, [record.eid]),
            notes: [],
            unobserved: false,
          }),
        );
        continue;
      }
      const bucket = pending.get(account) ?? { records: [], outside: 0, lookup: 0 };
      bucket.records.push(record);
      if (inWindow) bucket.lookup += 1;
      else bucket.outside += 1;
      pending.set(account, bucket);
    }
    for (const [account, bucket] of [...pending.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const cited = bucket.records.slice(0, MAX_CITED_RECORDS);
      const first = cited[0] as EvidenceRecord;
      const notes = [...(bucket.outside > 0 ? [NOTES.window] : []), ...(bucket.lookup > 0 ? [NOTES.lookup] : [])];
      out.push(
        emit(rule, ctx, {
          code: CODES.unwitnessed_unobserved,
          title: TITLES.unwitnessed_unobserved,
          mode: "diff",
          conditionKeys: aggregateKeys(account, target),
          account,
          anchor: cite(first, RECORD_FIELDS),
          rest: cited.slice(1).map((r) => cite(r, RECORD_FIELDS)),
          resources: cited.map(resourceOf),
          facts: {
            target_kind: target,
            count: bucket.records.length,
            outside_window: bucket.outside,
            lookup_not_ok: bucket.lookup,
          },
          attck: ["T1136.003"],
          external: ctx.facts.reach.externalPrincipal(false, first.kind, first.observed_at, [first.eid]),
          notes,
          unobserved: true,
        }),
      );
    }
  }
  return out;
}

const NEEDS: RuleNeed[] = ["iam.user", "iam.role", "iam.policy", "ev:identity", "ev:key", "ev:deploy"];
const EVENTS = eventNeeds(NEEDS);

// Per-check needs.
export const CHECK_DECLS: readonly CheckDecl[] = [
  ...[CODES.chain, CODES.chain_unobserved].map(
    (id): CheckDecl => ({
      id,
      mode: "log",
      needs: EVENTS,
      snapshot_needs: { kinds: ["iam.user", "iam.policy"], max_age_hours: HELD_MAX_AGE_HOURS },
    }),
  ),
  ...[CODES.policy_version, CODES.policy_version_unobserved].map(
    (id): CheckDecl => ({
      id,
      mode: "log",
      needs: EVENTS,
      snapshot_needs: { kinds: ["iam.policy"], max_age_hours: HELD_MAX_AGE_HOURS },
    }),
  ),
  { id: CODES.deployer_role_passed, mode: "log", needs: EVENTS },
  // A change check reads no IAM: it joins the created principal to the held full run's read, knows the install's own
  // role by its keyed name, and leaves a role a service made, unjoined, to the full run (principalFinding).
  {
    id: CODES.new_user,
    mode: "log",
    needs: EVENTS,
    snapshot_needs: { kinds: ["iam.user"], max_age_hours: HELD_MAX_AGE_HOURS },
  },
  ...[CODES.new_role, CODES.install_principal, CODES.service_linked_role].map(
    (id): CheckDecl => ({
      id,
      mode: "log",
      needs: EVENTS,
      snapshot_needs: { kinds: ["iam.role"], max_age_hours: HELD_MAX_AGE_HOURS },
    }),
  ),
  ...[CODES.unwitnessed, CODES.unwitnessed_unobserved, CODES.install_unwitnessed].map(
    (id): CheckDecl => ({ id, mode: "diff", needs: ["iam.user", "iam.role", ...EVENTS] }),
  ),
];

export const V003: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "New or privileged principals",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["diff", "log"],
  // Role context can be informational. Privilege and the original high-risk clauses retain their floor.
  band: ["info", "critical"],
  sources: ["aws ID-04", "aws ID-16", "aws DR-01", "attck T1136.003", "attck T1098"],
  needs: NEEDS,
  checkFact: "code",
  checks: CHECK_DECLS,
  eventWatch: [
    ...EVENT_FAMILIES.deploy,
    "CreateUser",
    ...ROLE_WRITES,
    "ListRoles",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AddUserToGroup",
    "CreateLoginProfile",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "CreateAccessKey",
  ],
  // (global-region events scope) is checked by the rule: its result is scoped to us-east-1, a global finding does not
  // match it through controlStatus.
  controls: ["C3"],
  remediation: "R-05",
  fixtures: {
    positive: [
      "fixtures/rules/V-003/pos/user-chain-admin-and-key.json",
      "fixtures/rules/V-003/pos/role-and-policy-version.json",
      "fixtures/rules/V-003/pos/unwitnessed-principal-and-group-unobserved.json",
      "fixtures/rules/V-003/pos/deployer-role-passed.json",
      "fixtures/rules/V-003/pos/service-role-inline-grant-used-deleted.json",
    ],
    negative: ["fixtures/rules/V-003/neg/deployer-creations-and-detached-policies.json"],
    empty: [
      "fixtures/rules/V-003/empty/iam-receipt-failed.json",
      "fixtures/rules/V-003/empty/events-receipt-failed.json",
    ],
  },
  evaluate(ctx) {
    const events = [...ctx.events].filter(succeeded).sort(byTime);
    const roles = roleHistory(ctx.events);
    const knownRoleCreations = new Set(ctx.history.baseline.filter(hasRoleHistory).map((f) => f.evidence[0]?.ref));
    const out: Finding[] = [];
    const explained = new Set<Eid>();
    for (const e of events) {
      if (e.event_name !== "CreateUser" && e.event_name !== "CreateRole") continue;
      const kind = e.event_name === "CreateUser" ? "iam.user" : "iam.role";
      const record = joinCreated(ctx, kind, e);
      if (record !== undefined) explained.add(record.eid);
      const chain = kind === "iam.user" ? chainOf(ctx, e, events, record) : undefined;
      const scope = { account: e.account, region: GLOBAL_REGION };
      // The global IAM write history vouches for name-to-generation joins. A previous-read canary has
      // nothing to compare on the first full run. An explicitly failed control or a partial family holds the join.
      const covered =
        kind === "iam.role" &&
        e.region === GLOBAL_REGION &&
        ctx.coverage.needStatus("ev:identity", scope) === "OK" &&
        ctx.coverage.controlStatus("C2", scope) !== "FAIL";
      const window =
        ctx.run.event_windows === undefined
          ? ctx.run.event_window
          : ctx.run.event_windows.find((w) => w.account === e.account && w.region === e.region);
      const iamScope = { account: e.account, region: "global" as const };
      const iamCurrent =
        ctx.run.profile === "full" &&
        ctx.coverage.needStatus("iam.role", iamScope) === "OK" &&
        !ctx.coverage.declaredUnread("iam.role", iamScope) &&
        ctx.coverage.controlStatus("C3", iamScope) === "PASS";
      const current = iamCurrent && requestString(e, "role.roleId_h") !== undefined ? record : undefined;
      const coverage =
        covered && window !== undefined
          ? { ...window, trust: ctx.coverage.needStatus("ev:trust/UpdateAssumeRolePolicy", scope) === "OK" }
          : undefined;
      const role =
        kind !== "iam.role"
          ? undefined
          : roleContext(
              e,
              roles,
              current,
              current?.material.AssumeRolePolicyDocument === undefined ? undefined : trustServicesOnly(current),
              iamCurrent,
              coverage,
              (r) => privilegeOf(ctx, ctx.facts.reach.iamIndex(), r),
            );
      const context =
        role?.risky === true ||
        role?.profile !== undefined ||
        role?.facts.role_service_trust_at_creation === true ||
        knownRoleCreations.has(e.tid)
          ? role
          : undefined;
      const f = principalFinding(V003, ctx, e, record, chain, context);
      if (f !== null) out.push(f);
    }
    for (const e of events) {
      if (e.event_name !== "CreatePolicyVersion" && e.event_name !== "SetDefaultPolicyVersion") continue;
      const f = policyVersionFinding(V003, ctx, e);
      if (f !== null) out.push(f);
    }
    for (const e of [...ctx.events].sort(byTime)) {
      const f = deployerPassFinding(V003, ctx, e);
      if (f !== null) out.push(f);
    }
    out.push(...diffFindings(V003, ctx, explained));
    return gateChecks(V003, ctx, out);
  },
  fingerprint(f): Sha256Hex {
    const anchor = f.evidence[0]?.ref ?? "";
    switch (f.facts.code) {
      case CODES.unwitnessed:
      case CODES.install_unwitnessed:
        return fingerprintFor(RULE_ID, major(), recordKeys(anchor as Eid));
      case CODES.unwitnessed_unobserved:
        return fingerprintFor(RULE_ID, major(), aggregateKeys(f.account, String(f.facts.target_kind)));
      default:
        return fingerprintFor(RULE_ID, major(), eventKeys(String(f.facts.principal_h), anchor as Tid));
    }
  },
};
