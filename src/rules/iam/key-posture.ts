import { z } from "zod";
import { globMatch, type OpCounter, opCounter } from "../../graph/glob.js";
import type { AccountId, CollectorReceipt, EvidenceRecord, Facts, FieldPath } from "../../model/index.js";
import { KeyedHash } from "../../model/index.js";
import { fullyRead } from "../../model/receipt.js";
import { parseArn } from "../../normalise/globs.js";
import { broadResources, coversService } from "../shared/glob.js";
import type { IamPostureEvidence, RuleCtx } from "../types.js";
import { type Doc, defaultDocument, type IamIndex, type Principal } from "./privilege.js";

// Active administrative IAM access keys are evaluated across identity policies, group policies, permissions
// boundaries, and applicable Organizations service control policies. Every layer must be read completely before an
// allow verdict is issued; any missing, malformed, or contradictory record yields an explicit unknown gap rather than
// assuming the restriction holds or does not hold.
//
// Long-term IAM access keys do not carry aws:MultiFactorAuthPresent in the request context, so a policy that gates
// administrative actions on MFA can still allow self-managed virtual MFA enrolment from the bare key unless explicit
// denies or boundaries block it. The evaluator therefore compares three distinct MFA contexts (absent, explicitly
// false, and explicitly true) alongside MFA-authenticated administrative IAM reads and IAM-wide grants.
//
// Credential evidence is bound to the exact immutable IAM user identity and dated within four hours of the credential
// report generation time. Any ambiguity in ARN-to-username matching, duplicate user identifiers, stale reports,
// out-of-sequence rotations, or missing policy versions holds the conclusion as unknown so stale or contradictory
// reads cannot mask an active key risk or fabricate a clean restriction verdict.
//
// A restriction verdict requires complete reads across all relevant policy layers. In that evidence, an explicit Deny
// overrides every Allow. An Allow additionally requires an identity or group grant, an Allow in any attached boundary,
// and an Allow at each applicable Organizations level. Conditions outside the supported
// aws:MultiFactorAuthPresent boolean operators are never guessed and yield an unknown request-context gap instead.
//
// Resource matching verifies the exact target user ARN and root-path virtual MFA ARN named after that user, using the
// policy document's declared language version to decide whether policy variables expand or stay literal.

type Mfa = "absent" | "false" | "true";
type Layer = "identity" | "boundary" | "scp";
export type Gap =
  | "key_inventory"
  | "credential_report"
  | "report_freshness"
  | "credential_generation"
  | "credential_identity"
  | "identity_receipt"
  | "group_inventory"
  | "policy_documents"
  | "boundary_document"
  | "org_membership"
  | "scp_inventory"
  | "scp_ancestry"
  | "request_context"
  | "admin_scope";
type Verdict =
  | { decision: "allowed" }
  | { decision: "restricted"; layer: Layer; explicit?: true }
  | { decision: "unknown"; gap: Gap };
const allowed: Verdict = { decision: "allowed" };
const held = (gap: Gap): Verdict => ({ decision: "unknown", gap });

const Conditions = z.array(
  z.looseObject({
    op: z.string(),
    key: z.string(),
    values: z.array(z.union([z.boolean(), z.string(), z.number()])).min(1),
  }),
);
const Select = z.array(z.string()).min(1);
const Statement = z
  .strictObject({
    Effect: z.enum(["Allow", "Deny"]),
    Action: Select.optional(),
    NotAction: Select.optional(),
    Resource: Select.optional(),
    NotResource: Select.optional(),
    // What the normaliser says beside the entries of either; the entries decide here.
    ResourceEvery: z.unknown().optional(),
    ResourceSome: z.unknown().optional(),
    ResourceSelf: z.unknown().optional(),
    ResourceShape: z.unknown().optional(),
    NotResourceEvery: z.unknown().optional(),
    NotResourceSelf: z.unknown().optional(),
    NotResourceSome: z.unknown().optional(),
    NotResourceShape: z.unknown().optional(),
    Condition: Conditions.min(1).optional(),
  })
  .refine(
    (s) =>
      (s.Action === undefined) !== (s.NotAction === undefined) &&
      (s.Resource === undefined) !== (s.NotResource === undefined),
  );
const Document = z.looseObject({
  Version: z.enum(["2008-10-17", "2012-10-17"]).optional(),
  Statement: z.array(Statement).min(1),
});

type DocTree = z.infer<typeof Document>;
type Stmt = z.infer<typeof Statement>;
type Match = boolean | null;
interface Request {
  action: string;
  resource: string;
  deviceFamily?: string;
  mfa: Mfa;
}

const MFA = "aws:multifactorauthpresent";
const BOOL = new Set(["Bool", "BoolIfExists", "Null"]);

function mfaConditionHolds(op: string, values: readonly string[], mfa: Mfa): boolean {
  if (op === "Null") return values[0] === "true" ? mfa === "absent" : mfa !== "absent";
  if (mfa === "absent") return op === "BoolIfExists";
  return values.includes(mfa);
}

function conditionsHold(st: Stmt, mfa: Mfa): Match {
  let unknown = false;
  for (const row of st.Condition ?? []) {
    const values = row.values.map(String);
    if (
      row.key.toLowerCase() !== MFA ||
      !BOOL.has(row.op) ||
      (row.op === "Null" && values.length !== 1) ||
      values.some((v) => v !== "true" && v !== "false")
    ) {
      unknown = true;
      continue;
    }
    if (!mfaConditionHolds(row.op, values, mfa)) return false;
  }
  return unknown ? null : true;
}

function select(list: readonly string[], negated: boolean, match: (entry: string) => Match): Match {
  let unknown = false;
  for (const entry of list) {
    const result = match(entry);
    if (result === true) return !negated;
    if (result === null) unknown = true;
  }
  return unknown ? null : negated;
}

function matchResource(
  entry: string,
  resource: string,
  name: string,
  read: IamPostureEvidence,
  budget: OpCounter,
  version: DocTree["Version"],
): Match {
  if (entry === "*") return true;
  const pattern = read.pattern(entry);
  if (pattern === undefined) return entry.startsWith("wild:") ? null : read.keyed(resource) === entry;
  if (version !== "2012-10-17") return globMatch(pattern, resource, { budget });
  const resolved = pattern.replaceAll(`\${aws:username}`, name);
  if (resolved.includes("${")) return null;
  return globMatch(resolved, resource, { budget });
}

function applies(
  st: Stmt,
  req: Request,
  name: string,
  read: IamPostureEvidence,
  budget: OpCounter,
  version: DocTree["Version"],
): Match {
  const action = select(st.Action ?? st.NotAction ?? [], st.NotAction !== undefined, (a) =>
    globMatch(a, req.action, { mode: "plain", caseInsensitive: true, budget }),
  );
  if (action === false) return false;
  const resource = select(st.Resource ?? st.NotResource ?? [], st.NotResource !== undefined, (r) =>
    matchResource(r, req.resource, name, read, budget, version),
  );
  if (resource === false) return false;
  const condition = conditionsHold(st, req.mfa);
  if (condition === false) return false;
  return action === true && resource === true && condition === true ? true : null;
}

function evaluate(
  docs: readonly DocTree[],
  req: Request,
  layer: Layer,
  name: string,
  read: IamPostureEvidence,
  budget: OpCounter,
  gap?: Gap,
): Verdict {
  let grant = false;
  let maybeAllow = false;
  let maybeDeny = false;
  let scopedDeviceDeny = false;
  for (const doc of docs)
    for (const st of doc.Statement) {
      const match = applies(st, req, name, read, budget, doc.Version);
      if (st.Effect === "Deny") {
        if (match === true) {
          // A denial on the sampled name proves a creation block only if it covers the device namespace.
          if (
            req.deviceFamily === undefined ||
            st.Resource?.some((entry) => entry === "*" || read.pattern(entry) === req.deviceFamily)
          )
            return { decision: "restricted", layer, explicit: true };
          scopedDeviceDeny = true;
        }
        if (match === null) maybeDeny = true;
      } else {
        if (match === true) grant = true;
        if (match === null) maybeAllow = true;
      }
    }
  if (gap !== undefined) return held(gap);
  if (scopedDeviceDeny) return held("request_context");
  if (!grant && !maybeAllow) return { decision: "restricted", layer };
  return grant && !maybeDeny ? allowed : held("request_context");
}

function touchesIam(action: string, budget?: OpCounter): boolean {
  return (
    action === "*" ||
    globMatch(action.split(":")[0] ?? "", "iam", {
      mode: "plain",
      caseInsensitive: true,
      budget,
    }) !== false
  );
}

function coversIam(actions: readonly string[], excluded: readonly string[] | undefined, budget?: OpCounter): boolean {
  return actions.some((a) => coversService(a, "iam")) || excluded?.every((a) => !touchesIam(a, budget)) === true;
}

// The posture may claim IAM-wide reach only when each layer allows it under the stated MFA
// context and no potentially applicable IAM deny remains. Scoped or unmodeled exceptions hold it.
function broadIam(docs: readonly DocTree[], layer: Layer, budget: OpCounter, gap?: Gap): Verdict {
  let broad = false;
  let maybeAllow = false;
  let maybeDeny = false;
  for (const doc of docs)
    for (const st of doc.Statement) {
      const applies = conditionsHold(st, "true");
      if (applies === false) continue;
      const allIam = coversIam(st.Action ?? [], st.NotAction, budget) && st.Resource?.includes("*") === true;
      if (st.Effect === "Allow") {
        if (allIam && applies === true) broad = true;
        if (
          (!allIam || applies === null) &&
          (st.NotAction !== undefined || st.Action?.some((a) => touchesIam(a, budget)))
        )
          maybeAllow = true;
        continue;
      }
      if (allIam && applies === true) return { decision: "restricted", layer, explicit: true };
      if (
        !coversIam(st.NotAction ?? [], undefined) &&
        (st.NotAction !== undefined || st.Action?.some((a) => touchesIam(a, budget)))
      )
        maybeDeny = true;
    }
  if (gap !== undefined) return held(gap);
  if (broad) return maybeDeny ? held("admin_scope") : allowed;
  return maybeAllow ? held("admin_scope") : { decision: "restricted", layer };
}

function intersection(results: readonly Verdict[]): Verdict {
  return (
    results.find((r) => r.decision === "restricted" && r.explicit === true) ??
    results.find((r) => r.decision === "unknown") ??
    results.find((r) => r.decision === "restricted") ??
    allowed
  );
}

interface ReadRef {
  record: EvidenceRecord;
  fields: FieldPath[];
}

function clean(ctx: RuleCtx, collector: "iam" | "orgs", account: AccountId): boolean {
  const receipts = ctx.coverage.receiptsFor(collector, account).filter((r) => r.region === "global");
  return receipts.length === 1 && receipts.every(fullyRead);
}

const Organization = z.looseObject({
  MasterAccountId: z.string().regex(/^\d{12}$/),
  FeatureSet: z.enum(["ALL", "CONSOLIDATED_BILLING"]).optional(),
  PolicyRootsRead: z.boolean().optional(),
  RootId_h: KeyedHash.optional(),
  RootPolicyTypes: z.array(z.looseObject({ Type: z.string(), Status: z.string() })).default([]),
  ScpInventoryRead: z.boolean().optional(),
  ListedScps: z.number().int().nonnegative().optional(),
});
const Scp = z.looseObject({
  PolicySummary: z.looseObject({ Type: z.literal("SERVICE_CONTROL_POLICY") }),
  Content: Document,
  TargetsRead: z.literal(true),
  Targets: z
    .array(
      z.looseObject({
        TargetId_h: KeyedHash,
        Type: z.enum(["ACCOUNT", "ORGANIZATIONAL_UNIT", "ROOT"]),
      }),
    )
    .default([]),
});

type ScpLevel = { docs: DocTree[]; unread: boolean };
type Restrictions = { layers: ScpLevel[]; gap?: Gap; refs: ReadRef[] };

// Organization service control policy evaluation verifies every layer of the account's ancestry before treating an
// account as unrestricted by Organizations. Standalone accounts bypass SCP intersection only when the collector
// recorded an explicit standalone proof for that account. Member accounts require an uncontradicted organization
// record, a verified root identifier and policy-type state, complete SCP inventory listing, complete target lists on
// every SCP document, and an unbroken chain of organizational unit parents up to that root. If any of those reads is
// missing, truncated, malformed, or disagrees across records, the SCP layer reports an explicit gap instead of
// assuming an allow or a restriction.
function scpsOf(ctx: RuleCtx, account: AccountId, read: IamPostureEvidence): Restrictions {
  const missing = (gap: Gap, refs: ReadRef[] = []): Restrictions => ({ layers: [], refs, gap });
  if (read.standalone === account) return { layers: [], refs: [] };
  const current = (kind: "orgs.organization" | "orgs.account" | "orgs.policy") =>
    ctx.snapshot.byKind(kind).filter((r) => r.collector_run_id === ctx.run.run_id);
  const orgs = current("orgs.organization").flatMap((record) => {
    const parsed = Organization.safeParse(record.material);
    return parsed.success ? [{ record, org: parsed.data }] : [];
  });
  const plausible = orgs.filter(
    ({ record, org }) =>
      org.MasterAccountId === account ||
      record.source.account === account ||
      read.orgPath?.(record.source.account, account)?.root !== undefined ||
      current("orgs.account").some(
        (r) => r.source.account === record.source.account && r.material.Id === account && !read.incomplete(r),
      ),
  );
  if (plausible.length !== 1) return missing("org_membership");
  const selected = plausible[0];
  if (selected === undefined || read.incomplete(selected.record, ["material.MasterAccountId", "material.FeatureSet"]))
    return missing("org_membership");
  const { record, org } = selected;
  const refs: ReadRef[] = [
    {
      record,
      fields: [
        "material.MasterAccountId",
        "material.FeatureSet",
        "material.RootId_h",
        "material.PolicyRootsRead",
        "material.RootPolicyTypes",
        "material.ScpInventoryRead",
        "material.ListedScps",
      ],
    },
  ];
  if (org.MasterAccountId === account || org.FeatureSet === "CONSOLIDATED_BILLING") return { layers: [], refs };
  const member = current("orgs.account").find(
    (r) => r.source.account === record.source.account && r.material.Id === account,
  );
  if (member !== undefined) refs.push({ record: member, fields: ["material.Id"] });
  const root =
    org.PolicyRootsRead === true && !read.incomplete(record, ["material.RootId_h", "material.RootPolicyTypes"])
      ? org.RootId_h
      : undefined;
  const kind = org.RootPolicyTypes.filter((t) => t.Type === "SERVICE_CONTROL_POLICY");
  const accountHash = read.keyed(account);
  const candidates = current("orgs.policy").filter(
    (r) =>
      r.source.account === record.source.account && Scp.shape.PolicySummary.safeParse(r.material.PolicySummary).success,
  );
  if (root !== undefined && kind.length === 0) {
    const hasAttachment = candidates.some((policy) => {
      const targets = Scp.shape.Targets.safeParse(policy.material.Targets).data ?? [];
      return targets.some(
        (t) => (t.Type === "ROOT" && t.TargetId_h === root) || (t.Type === "ACCOUNT" && t.TargetId_h === accountHash),
      );
    });
    return !hasAttachment && clean(ctx, "orgs", record.source.account)
      ? { layers: [], refs }
      : missing("scp_inventory", refs);
  }
  if (root !== undefined && kind.length === 1 && kind[0]?.Status !== "ENABLED") return missing("scp_inventory", refs);
  const enabled = root !== undefined && kind.length === 1 && kind[0]?.Status === "ENABLED";
  const path = read.orgPath?.(record.source.account, account);
  const consistent = path?.root === undefined || root === undefined || read.keyed(path.root) === root;
  const provenRoot = root ?? (path?.root === undefined ? undefined : read.keyed(path.root));
  const levels = new Map<string, ScpLevel>();
  for (const id of [
    ...(provenRoot === undefined ? [] : [`ROOT/${provenRoot}`]),
    ...(consistent ? (path?.units ?? []) : []).map((id) => `ORGANIZATIONAL_UNIT/${read.keyed(id)}`),
    `ACCOUNT/${accountHash}`,
  ])
    levels.set(id, { docs: [], unread: false });
  let incomplete =
    candidates.length !== org.ListedScps ||
    org.ScpInventoryRead !== true ||
    !(path?.inventoryComplete ?? clean(ctx, "orgs", record.source.account));
  let ou = false;
  for (const policy of candidates) {
    const targets = Scp.shape.Targets.safeParse(policy.material.Targets).data;
    if (
      !targets ||
      policy.material.TargetsRead !== true ||
      read.incomplete(policy, ["material.Targets", "material.TargetsRead", "material.PolicySummary"]) ||
      targets.some((t) => t.Type === "ROOT" && provenRoot !== undefined && t.TargetId_h !== provenRoot)
    ) {
      incomplete = true;
      continue;
    }
    const content = Document.safeParse(policy.material.Content).data;
    let applicable = false;
    for (const t of targets) {
      ou ||= t.Type === "ORGANIZATIONAL_UNIT";
      const level = levels.get(`${t.Type}/${t.TargetId_h}`);
      if (!level) continue;
      applicable = true;
      if (!content || read.incomplete(policy, ["material.Content"])) level.unread = true;
      else level.docs.push(content);
    }
    if (applicable)
      refs.push({ record: policy, fields: ["material.Content", "material.TargetsRead", "material.Targets"] });
  }
  const layers = [...levels.values()];
  for (const level of layers) level.unread ||= !enabled || incomplete || !level.docs.length;
  const gap = !enabled ? "scp_inventory" : ou && (!consistent || !path?.root) ? "scp_ancestry" : undefined;
  return { layers, refs, ...(gap ? { gap } : {}) };
}

function policiesPresent(raw: unknown): boolean {
  if (raw === undefined) return true;
  return z.array(z.object({ PolicyDocument: Document })).safeParse(raw).success;
}

export function unreadIamInputs(receipts: readonly CollectorReceipt[]): Set<string> {
  return new Set(receipts.flatMap((receipt) => receipt.errors.map((error) => error.api)));
}

function identityGap(
  ctx: RuleCtx,
  p: Principal,
  index: IamIndex,
  read: IamPostureEvidence,
  receipts: readonly CollectorReceipt[],
  unread: Set<string>,
): Gap | undefined {
  // Reconciliation and the document checks below still require the identity inventory and defaults.
  const onlyVersionReadsFailed =
    receipts.length === 1 &&
    receipts.every(
      (r) =>
        r.status === "PARTIAL" &&
        (r.declared?.length ?? 0) === 0 &&
        unread.size === 1 &&
        unread.has("iam:ListPolicyVersions"),
    );
  if (
    (!clean(ctx, "iam", p.record.source.account) && !onlyVersionReadsFailed) ||
    ctx.coverage.controlStatus("C3", { account: p.record.source.account, region: "global" }) !== "PASS"
  )
    return "identity_receipt";
  if (
    p.groupsUnobserved > 0 ||
    p.record.volatile.GroupMembershipComplete !== true ||
    read.incomplete(p.record, ["material.GroupList_h"])
  )
    return "group_inventory";
  const groups = p.record.material.GroupList_h;
  if (Array.isArray(groups))
    for (const h of new Set(groups)) {
      const key = `${p.record.source.account}|${h}`;
      const group = index.groupByName.get(key);
      if (
        group === undefined ||
        index.duplicateGroups.has(key) ||
        group.collector_run_id !== ctx.run.run_id ||
        group.source.api !== "iam:GetAccountAuthorizationDetails" ||
        read.incomplete(group, ["material.GroupName_h", "material.GroupPolicyList", "material.AttachedManagedPolicies"])
      )
        return "group_inventory";
      if (group.volatile.PolicyInventoryComplete !== true || !policiesPresent(group.material.GroupPolicyList))
        return "policy_documents";
    }
  if (
    p.record.collector_run_id !== ctx.run.run_id ||
    p.record.material.IamJoinAmbiguous === true ||
    p.record.volatile.PolicyInventoryComplete !== true ||
    read.incomplete(p.record, ["material.UserPolicyList", "material.AttachedManagedPolicies"]) ||
    !policiesPresent(p.record.material.UserPolicyList) ||
    p.unresolved > 0
  )
    return "policy_documents";
  return undefined;
}

function treeOf(doc: Doc, p: Principal, ctx: RuleCtx, index: IamIndex, read: IamPostureEvidence): DocTree | undefined {
  if (
    doc.by_arn ||
    p.record.material.IamJoinAmbiguous === true ||
    p.record.collector_run_id !== ctx.run.run_id ||
    p.record.source.api !== "iam:GetAccountAuthorizationDetails" ||
    doc.record.source.account !== p.record.source.account ||
    doc.record.source.api !== "iam:GetAccountAuthorizationDetails" ||
    doc.record.collector_run_id !== ctx.run.run_id ||
    doc.record.material.IamJoinAmbiguous === true
  )
    return undefined;
  if (doc.via !== undefined) {
    const group = doc.via.record;
    const memberships = p.record.material.GroupList_h;
    if (
      group.source.account !== p.record.source.account ||
      group.collector_run_id !== ctx.run.run_id ||
      group.source.api !== "iam:GetAccountAuthorizationDetails" ||
      !Array.isArray(memberships) ||
      !memberships.includes(group.material.GroupName_h ?? null) ||
      read.incomplete(group, ["material.GroupName_h"]) ||
      read.incomplete(p.record, [`material.GroupList_h[${memberships.indexOf(group.material.GroupName_h ?? null)}]`]) ||
      index.duplicateGroups.has(`${group.source.account}|${group.material.GroupName_h}`)
    )
      return undefined;
  }
  if (doc.attachmentField && read.incomplete(doc.via?.record ?? p.record, [doc.attachmentField])) return undefined;
  if (doc.origin === "inline")
    return read.incomplete(doc.record, doc.fields) ? undefined : Document.safeParse(doc.tree).data;
  const found = defaultDocument(doc.record, true);
  return found === null || read.incomplete(doc.record, found.fields) ? undefined : Document.safeParse(found.tree).data;
}

const Report = z.looseObject({
  mfa_active: z.boolean(),
  user_creation_time: z.string(),
  access_key_1_last_rotated: z.string().optional(),
  access_key_2_last_rotated: z.string().optional(),
  access_key_1_active: z.boolean(),
  access_key_2_active: z.boolean(),
});

const REPORT_FIELDS = [
  "material.arn_h",
  "material.IamJoinAmbiguous",
  "material.mfa_active",
  "material.user_creation_time",
  "material.access_key_1_active",
  "material.access_key_2_active",
  "volatile.GeneratedTime",
] satisfies FieldPath[];
const USER_FIELDS = ["material.Arn_h", "material.CreateDate", "material.IamJoinAmbiguous"] satisfies FieldPath[];
const KEY_FIELDS = [
  "material.UserId_h",
  "material.Status",
  "material.CreateDate",
  "material.IamJoinAmbiguous",
] satisfies FieldPath[];
const USE_FIELDS = [
  "material.AccessKeyLastUsedRead",
  "volatile.AccessKeyLastUsed.State",
  "volatile.AccessKeyLastUsed.LastUsedDate",
] satisfies FieldPath[];

function keyUseFacts(keys: readonly EvidenceRecord[], read: IamPostureEvidence): Facts {
  let used = 0;
  let unused = 0;
  for (const key of keys) {
    const last = key.volatile.AccessKeyLastUsed;
    if (
      key.material.AccessKeyLastUsedRead !== true ||
      read.incomplete(key, USE_FIELDS) ||
      !last ||
      typeof last !== "object" ||
      Array.isArray(last)
    )
      continue;
    if (last.State === "used" && Number.isFinite(timestamp(last.LastUsedDate))) used++;
    if (last.State === "never") unused++;
  }
  return {
    ...(used ? { keys_with_recorded_use: used } : {}),
    ...(unused ? { keys_without_recorded_use: unused } : {}),
  };
}

// IAM may return its cached credential report for up to four hours.
const REPORT_MAX_AGE_MS = 4 * 60 * 60 * 1000;

function timestamp(value: unknown): number {
  return typeof value === "string" ? Date.parse(value) : NaN;
}

// Credential report reconciliation binds the IAM user, its active access keys, and the account's credential report
// row to one consistent point in time. The credential report must come from the current run, belong to the same
// account, carry no dropped or ambiguous identity fields, and have a generation timestamp at most four hours old and
// not ahead of observation time. The immutable user creation timestamp and every active access key's creation time
// must match the report's active slot counts and rotation dates so recreated users, rotated keys, or stale cached
// reports never produce a false allow or false restriction verdict.
function credentialEvidence(
  ctx: RuleCtx,
  user: EvidenceRecord,
  row: EvidenceRecord | undefined,
  keys: readonly EvidenceRecord[],
  read: IamPostureEvidence,
): { gap?: Gap; count?: number; enrolled?: boolean; usage?: Facts; fields: FieldPath[] } {
  const fields: FieldPath[] = [...REPORT_FIELDS];
  if (
    row === undefined ||
    row.source.api !== "iam:GetCredentialReport" ||
    row.collector_run_id !== ctx.run.run_id ||
    row.source.account !== user.source.account ||
    read.incomplete(row, [
      "material.arn_h",
      "material.IamJoinAmbiguous",
      "material.user_creation_time",
      "volatile.GeneratedTime",
    ])
  )
    return { gap: "credential_report", fields };
  const generated = timestamp(row.volatile.GeneratedTime);
  if (
    !Number.isFinite(generated) ||
    generated > timestamp(row.observed_at) ||
    generated > timestamp(ctx.clock.now) ||
    timestamp(ctx.clock.now) - generated > REPORT_MAX_AGE_MS
  )
    return { gap: "report_freshness", fields };

  if (user.material.IamJoinAmbiguous === true || row.material.IamJoinAmbiguous === true)
    return { gap: "credential_identity", fields };
  const userCreated = timestamp(user.material.CreateDate);
  if (
    user.collector_run_id !== ctx.run.run_id ||
    user.source.api !== "iam:GetAccountAuthorizationDetails" ||
    read.incomplete(user, USER_FIELDS) ||
    !Number.isFinite(userCreated) ||
    userCreated !== timestamp(row.material.user_creation_time) ||
    userCreated >= generated ||
    userCreated > timestamp(user.observed_at)
  )
    return { gap: "credential_generation", fields };

  const usage: Facts = {};
  for (const slot of [1, 2] as const) {
    const field = `access_key_${slot}_last_used_state` as const;
    const path = `volatile.${field}` as const;
    const value = row.volatile[field];
    if ((value === "used" || value === "never") && !read.incomplete(row, [path])) {
      usage[field] = value;
      fields.push(path);
    }
  }

  const report = Report.safeParse(row.material).data;
  if (!report || read.incomplete(row, REPORT_FIELDS)) return { gap: "credential_report", fields, usage };

  const dateFields = ["material.access_key_1_last_rotated", "material.access_key_2_last_rotated"] satisfies FieldPath[];
  fields.push(...dateFields);
  const slotDates = [report.access_key_1_last_rotated, report.access_key_2_last_rotated].map(timestamp);
  const enabledSlots = [report.access_key_1_active, report.access_key_2_active];
  const dates = slotDates.filter((_date, slot) => enabledSlots[slot]);
  if (read.incomplete(row, dateFields) || dates.some((date) => !(date >= userCreated && date < generated)))
    return { gap: "credential_generation", fields, usage };

  const current = keys.filter((key) => key.collector_run_id === ctx.run.run_id);
  const active = current.filter((key) => key.material.Status === "Active");
  if (
    active.length !== dates.length ||
    (active.length === 0 &&
      (!clean(ctx, "iam", user.source.account) ||
        ctx.coverage.controlStatus("C3", { account: user.source.account, region: "global" }) !== "PASS")) ||
    current.some(
      (key) =>
        key.source.api !== "iam:ListAccessKeys" ||
        key.material.IamJoinAmbiguous === true ||
        key.material.UserId_h !== user.resource.stable_id_h ||
        !["Active", "Inactive", "Expired"].some((status) => status === key.material.Status) ||
        read.incomplete(key, ["material.Status", "material.UserId_h"]),
    )
  )
    return { gap: "key_inventory", fields, usage };

  const keyDates = active.map((key) => timestamp(key.material.CreateDate));
  const inactiveReportDates = slotDates.filter((_date, slot) => !enabledSlots[slot]);
  if (
    new Set(dates).size !== dates.length ||
    new Set(keyDates).size !== keyDates.length ||
    dates.some((date) => inactiveReportDates.includes(date)) ||
    current.some((key) => {
      const date = timestamp(key.material.CreateDate);
      return (
        read.incomplete(key, KEY_FIELDS) ||
        timestamp(key.observed_at) < generated ||
        !Number.isFinite(date) ||
        (key.material.Status !== "Active" && dates.includes(date))
      );
    }) ||
    keyDates.some((date) => !dates.includes(date))
  )
    return { gap: "credential_generation", fields, usage };
  return { count: active.length, enrolled: report.mfa_active, fields, usage };
}

export { ADMIN_KEY_MFA, ADMIN_KEY_MFA_TITLE } from "./key-posture-terms.js";

export function adminKeyPosture(
  ctx: RuleCtx,
  p: Principal,
  index: IamIndex,
): { facts: Facts; refs: ReadRef[]; high: boolean; unobserved: boolean } | null {
  const read = ctx.iamPosture;
  if (read === undefined || p.kind !== "user") return null;
  const arnH = KeyedHash.safeParse(p.record.material.Arn_h).data;
  const arn = arnH === undefined ? undefined : read.arn(arnH);
  const user = arn === undefined ? null : parseArn(arn);
  const name = user?.resource.split("/").at(-1);
  const keys = (index.keysByUser.get(p.record.resource.stable_id_h) ?? []).filter(
    (r) => r.source.account === p.record.source.account,
  );
  const ownedKeys = keys.filter(
    (r) =>
      r.collector_run_id === ctx.run.run_id &&
      r.source.api === "iam:ListAccessKeys" &&
      r.material.IamJoinAmbiguous !== true &&
      !read.incomplete(r, ["material.UserId_h"]),
  );
  const observedKeys = ownedKeys.filter((r) => !read.incomplete(r, ["material.Status"]));
  const active = observedKeys.filter((r) => r.material.Status === "Active");
  const inactive = observedKeys.filter((r) => r.material.Status === "Inactive");
  const reportRow = arnH === undefined ? undefined : index.reportByArnH.get(arnH);
  const credential = credentialEvidence(ctx, p.record, reportRow, keys, read);
  if (credential.count === 0) return null;

  const identity = p.docs.map((d) => treeOf(d, p, ctx, index, read));
  const iamReceipts = ctx.coverage.receiptsFor("iam", p.record.source.account).filter((r) => r.region === "global");
  const unreadInputs = unreadIamInputs(iamReceipts);
  const iGap =
    identityGap(ctx, p, index, read, iamReceipts, unreadInputs) ??
    (identity.some((d) => d === undefined) ? "policy_documents" : undefined);
  const identityTrees = identity.filter((d): d is DocTree => d !== undefined);
  const grantObserved = identityTrees.some((tree) =>
    tree.Statement.some(
      (st) => st.Effect === "Allow" && broadResources(st) && coversIam(st.Action ?? [], st.NotAction),
    ),
  );
  if (!grantObserved && iGap === undefined) return null;

  const sameRead = (record: EvidenceRecord) =>
    record.source.account === p.record.source.account && record.collector_run_id === ctx.run.run_id;
  const refs: ReadRef[] = [
    {
      record: p.record,
      fields: [
        ...USER_FIELDS,
        "volatile.GroupMembershipComplete",
        "volatile.PolicyInventoryComplete",
        "volatile.BoundaryAttachmentComplete",
        "material.GroupList_h",
        "material.AttachedManagedPolicies",
        "material.PermissionsBoundary",
      ],
    },
    ...ownedKeys.map((record) => ({ record, fields: [...KEY_FIELDS, ...USE_FIELDS] })),
    ...p.docs.flatMap(({ record, fields, via, origin, by_arn }) => [
      ...(sameRead(record)
        ? [
            {
              record,
              fields: origin === "inline" || by_arn ? fields : (defaultDocument(record, true)?.fields ?? fields),
            },
          ]
        : []),
      ...(via !== undefined && sameRead(via.record) ? [{ record: via.record, fields: [...via.fields] }] : []),
    ]),
    ...(reportRow !== undefined && sameRead(reportRow) ? [{ record: reportRow, fields: credential.fields }] : []),
  ];
  const boundaryRecord = p.boundaryRecord;
  const boundaryDoc = boundaryRecord === undefined ? null : defaultDocument(boundaryRecord, true);
  if (boundaryRecord !== undefined && sameRead(boundaryRecord))
    refs.push({ record: boundaryRecord, fields: boundaryDoc?.fields ?? [] });
  const org = scpsOf(ctx, p.record.source.account, read);
  refs.push(...org.refs);

  const boundaryAttachmentKnown =
    p.record.volatile.BoundaryAttachmentComplete === true &&
    !read.incomplete(p.record, ["material.PermissionsBoundary"]);
  const boundary =
    boundaryRecord === undefined ||
    boundaryDoc === null ||
    !sameRead(boundaryRecord) ||
    boundaryRecord.source.api !== "iam:GetAccountAuthorizationDetails" ||
    boundaryRecord.material.IamJoinAmbiguous === true ||
    p.record.material.IamJoinAmbiguous === true ||
    !boundaryAttachmentKnown ||
    read.incomplete(boundaryRecord, boundaryDoc.fields)
      ? undefined
      : Document.safeParse(boundaryDoc.tree).data;
  const noBoundary = boundaryAttachmentKnown && p.boundary === "none";
  const budget = opCounter(300_000);
  const boundaryGap = !noBoundary && boundary === undefined ? "boundary_document" : undefined;
  const scpGap = org.gap ?? (org.layers.some((level) => level.unread) ? "scp_inventory" : undefined);
  const policyReadGap = iGap ?? boundaryGap ?? scpGap;
  type Assessment = { observed: Verdict; restricted: boolean };
  const combine = (checks: readonly Assessment[]): Assessment => ({
    observed: intersection(checks.map((check) => check.observed)),
    restricted: checks.some((check) => check.restricted),
  });
  const assess = (evaluateLayer: (docs: readonly DocTree[], layer: Layer, gap?: Gap) => Verdict): Assessment => {
    if (policyReadGap !== undefined) return { observed: held(policyReadGap), restricted: false };
    const identity = evaluateLayer(identityTrees, "identity", iGap);
    const boundaryResult = noBoundary
      ? allowed
      : boundary === undefined
        ? held("boundary_document")
        : evaluateLayer([boundary], "boundary");
    const scpResults = org.layers.map((level) =>
      evaluateLayer(level.docs, "scp", level.unread ? "scp_inventory" : undefined),
    );
    if (org.gap) scpResults.push(held(org.gap));
    const scp =
      scpResults.find((r) => r.decision === "restricted" && r.explicit) ??
      scpResults.find((r) => r.decision === "restricted") ??
      intersection(scpResults);
    const layers = [identity, boundaryResult, scp];
    // Keep actual policy decisions separate from the grade, which only applies proven restrictions.
    return {
      observed: intersection(layers),
      restricted: layers.some((layer) => layer.decision === "restricted"),
    };
  };
  const decide = (req: Request): Assessment =>
    assess((docs, layer, gap) => evaluate(docs, req, layer, name ?? "", read, budget, gap));
  function at(mfa: Mfa): Assessment {
    if (
      arn === undefined ||
      name === undefined ||
      user?.service !== "iam" ||
      user.region !== "" ||
      user.account !== p.record.source.account ||
      !user.resource.startsWith("user/") ||
      !/^[A-Za-z0-9+=,.@_-]{1,64}$/.test(name)
    ) {
      const unknown = held("request_context");
      return { observed: unknown, restricted: false };
    }
    // A fixed self-scope for the policy comparison. No device availability or successful operation is inferred.
    return combine([
      decide({
        action: "iam:CreateVirtualMFADevice",
        resource: `arn:${user.partition}:iam::${user.account}:mfa/${name}`,
        deviceFamily: `arn:${user.partition}:iam::${user.account}:mfa/*`,
        mfa,
      }),
      decide({ action: "iam:EnableMFADevice", resource: arn, mfa }),
    ]);
  }
  const absent = at("absent");
  const explicitFalse = at("false").observed;
  const explicitTrue = at("true").observed;
  const administrative = decide({ action: "iam:GetAccountAuthorizationDetails", resource: "*", mfa: "true" });
  const wide = assess((docs, layer, gap) => broadIam(docs, layer, budget, gap));
  const posture = combine([absent, wide]);
  const sampledRead = administrative.observed;
  const observed =
    posture.observed.decision !== "allowed"
      ? posture.observed
      : sampledRead.decision === "restricted"
        ? held("admin_scope")
        : sampledRead;
  const result = credential.gap === undefined ? observed : held(credential.gap);
  const high = active.length > 0 && grantObserved && !posture.restricted;
  const unobserved = active.length === 0 || !grantObserved;
  const facts: Facts = {
    key_posture: result.decision,
    observed_active_keys: active.length,
    grant_observed: grantObserved,
    ...(unreadInputs.has("iam:ListPolicyVersions") ? { posture_versions_unread: true } : {}),
    ...(iGap === "identity_receipt" ? { posture_identity_unread: true } : {}),
    ...keyUseFacts(ownedKeys, read),
    ...credential.usage,
    ...(inactive.length ? { observed_inactive_keys: inactive.length } : {}),
    ...(credential.enrolled === undefined ? {} : { mfa_enrolled: credential.enrolled }),
    mfa_absent: absent.observed.decision,
    mfa_false: explicitFalse.decision,
    mfa_true: explicitTrue.decision,
    mfa_admin_read: administrative.observed.decision,
    mfa_iam_wide: wide.observed.decision,
    ...(boundaryGap !== undefined ? { posture_boundary_unread: true } : {}),
    ...(scpGap !== undefined ? { posture_scp_unread: true } : {}),
    ...(result.decision === "unknown" ? { posture_gap: result.gap } : {}),
    ...(result.decision === "restricted"
      ? { posture_layer: result.layer, ...(result.explicit ? { posture_explicit_deny: true } : {}) }
      : {}),
    ...Object.fromEntries(
      Object.entries({
        absent: absent.observed,
        false: explicitFalse,
        true: explicitTrue,
        admin_read: administrative.observed,
        iam_wide: wide.observed,
      }).flatMap<readonly [string, string | boolean]>(([key, v]) =>
        v.decision === "unknown"
          ? [[`mfa_${key}_gap`, v.gap]]
          : v.decision === "restricted"
            ? [[`mfa_${key}_layer`, v.layer], ...(v.explicit ? [[`mfa_${key}_explicit_deny`, true] as const] : [])]
            : [],
      ),
    ),
  };
  return { facts, refs, high, unobserved };
}
