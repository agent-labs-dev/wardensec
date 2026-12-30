import { z } from "zod";
import type {
  AccountId,
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Sev,
} from "../../model/index.js";
import {
  EVENT_FAMILIES,
  type EventKey,
  eventKey,
  familyOf,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
} from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { eventNeeds, gateChecks } from "../checks.js";
import {
  ACCOUNT_RE,
  citationProvenance,
  isVerifiedTrue,
  type OrgSet,
  type VerifiedFact,
  verified,
} from "../facts/index.js";
import { factKey } from "../facts/scope.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed, ScopeRef } from "../types.js";

// V-008 Snapshot / export exfil (aws DT-04, NW-02 slice, DT-05; T1537/T1530).
const RULE_ID = "V-008";
const VERSION = "1.0";

// Each predicate clause, with the catalog check it realises (row; places NW-02 as a slice).
export const CHECKS = {
  ebs_snapshot_shared: "DT-04",
  ami_shared: "DT-04",
  rds_snapshot_shared: "DT-04",
  block_public_access: "DT-04",
  share_event: "DT-04",
  copy_export_event: "DT-05",
  create_key_chain: "DT-05",
  rds_public: "NW-02",
  rds_public_event: "NW-02",
  exposed_then_reverted: "DT-04",
} as const;
export type Check = keyof typeof CHECKS;

export const TITLES = {
  share_unknown: "Snapshot or image shared with an account whose membership is unknown",
  ebs_public: "EBS snapshot shared publicly",
  ebs_external: "EBS snapshot shared with an out-of-org account",
  ami_public: "AMI shared publicly",
  ami_external: "AMI shared with an out-of-org account",
  rds_snapshot_public: "RDS snapshot shared publicly",
  rds_snapshot_external: "RDS snapshot shared with an out-of-org account",
  rds_public: "RDS database publicly accessible",
  block_public_access_unblocked: "EBS snapshot public sharing not blocked",
  block_public_access_new_only: "EBS snapshot block-public-access blocks new sharing only",
  block_public_access_unobserved: "EBS snapshot block-public-access state unobserved",
  share_event: "Snapshot or image sharing attribute modified",
  copy_export_event: "Snapshot copied, exported or restored",
  rds_public_event: "RDS instance modified to publicly accessible",
  create_key_chain: "Customer key created then used for a snapshot copy or export by the same principal",
  exposed_then_reverted: "Exposure setting written then reverted on one resource within 24 hours",
} as const;

// Coverage phrases (plain text, Finding.coverage_note).
const BPA_REGION_NOTE =
  "block-public-access state unobserved: ec2 GetSnapshotBlockPublicAccessState left no record for the region";
const BPA_ACCOUNT_NOTE =
  "block-public-access state unobserved: ec2 GetSnapshotBlockPublicAccessState left no record in any region";
const ORG_NOTE = "orgs receipt not OK: org membership of the named account unobserved";
const PBD_NOTE = "public by design entries not matchable (record carries no ARN hash)";

const EC2_SOURCE = "ec2.amazonaws.com";
const RDS_SOURCE = "rds.amazonaws.com";
const KMS_SOURCE = "kms.amazonaws.com";
const SHARE_EVENTS: ReadonlySet<string> = new Set([
  "ModifySnapshotAttribute",
  "ModifyImageAttribute",
  "ModifyDBSnapshotAttribute",
  "ModifyDBClusterSnapshotAttribute",
]);
const COPY_EXPORT_EVENTS: ReadonlySet<string> = new Set([
  "CopyDBSnapshot",
  "CopyDBClusterSnapshot",
  "RestoreDBClusterFromSnapshot",
  "StartExportTask",
  "RestoreDBInstanceFromDBSnapshot",
]);
const KEY_FOLLOW_UPS: ReadonlySet<string> = new Set(["CopyDBSnapshot", "CopyDBClusterSnapshot", "StartExportTask"]);
const KMS_KEY_RESOURCE_RE = /^AWS::KMS::Key$/;

// normalise/kinds.ts shapes: an account id stays literal, an ARN becomes `<field>_h`, a permission list is a set-valued
// object list, `Restore[]` keeps `all` and account ids literal.
const Permission = z.looseObject({ Group: z.literal("all").optional(), UserId: z.string().optional() });
const SnapshotMaterial = z.looseObject({
  CreateVolumePermissions: z.array(Permission).default([]),
  Encrypted: z.boolean().optional(),
  KmsKeyId_h: KeyedHashSchema.optional(),
});
const BlockPublicAccessMaterial = z.looseObject({
  State: z.enum(["block-all-sharing", "block-new-sharing", "unblocked"]).optional(),
});
type BlockState = NonNullable<z.infer<typeof BlockPublicAccessMaterial>["State"]>;
const ImageMaterial = z.looseObject({
  Public: z.boolean().optional(),
  LaunchPermissions: z.array(Permission).default([]),
});
const RdsSnapshotMaterial = z.looseObject({
  Restore: z.array(z.string()).default([]),
  Encrypted: z.boolean().optional(),
  KmsKeyId_h: KeyedHashSchema.optional(),
});
const DatabaseMaterial = z.looseObject({
  PubliclyAccessible: z.boolean().optional(),
  DBInstanceArn_h: KeyedHashSchema.optional(),
  DBClusterArn_h: KeyedHashSchema.optional(),
});
const ExportTaskMaterial = z.looseObject({ KmsKeyId_h: KeyedHashSchema.optional() });
const KeyMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  KeyManager: z.enum(["AWS", "CUSTOMER"]).optional(),
});
interface ShareSummary {
  public: boolean;
  targets: number;
  org: number;
  known_external: number;
  external: number;
  unknown: number;
}

function summarise(isPublic: boolean, ids: readonly string[], org: OrgSet, account: string): ShareSummary {
  const s: ShareSummary = { public: isPublic, targets: 0, org: 0, known_external: 0, external: 0, unknown: 0 };
  for (const id of ids) {
    if (!ACCOUNT_RE.test(id)) continue;
    s.targets += 1;
    s[org.classify(id, account)] += 1;
  }
  return s;
}

// Out-of-org or `all`; an account of undecided membership is reported, never assumed in-org (I1, I9).
function flagged(s: ShareSummary): boolean {
  return s.public || s.external > 0 || s.unknown > 0;
}

// ---- shared builders ----

const USABLE: ReadonlySet<string> = new Set(["OK", "PARTIAL", "SUSPECT_ZERO"]);

function scopeOfRecord(record: EvidenceRecord): ScopeRef {
  return { account: record.source.account, region: record.source.region };
}

// A record from a scope without a usable receipt cannot be cited (I9); the engine reports that scope UNOBSERVED.
function usable(ctx: RuleCtx, record: EvidenceRecord): boolean {
  return USABLE.has(ctx.coverage.needStatus(record.kind, scopeOfRecord(record)));
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function presentFields(record: EvidenceRecord, candidates: readonly FieldPath[]): FieldPath[] {
  return candidates.filter((f) => record.material[f.replace(/^material\./, "")] !== undefined).sort();
}

function principalKey(e: EventRecord): KeyedHash {
  return e.principal.session_issuer_h ?? e.principal.arn_h;
}

function succeeded(e: EventRecord): boolean {
  return e.error_code === undefined;
}

function crossAccount(ctx: RuleCtx, e: EventRecord): boolean {
  return e.principal.account !== e.account || isVerifiedTrue(ctx.facts.ownership.callerOutsideOrg(e));
}

function ms(e: EventRecord): number {
  return Date.parse(e.time);
}

function byTime(a: EventRecord, b: EventRecord): number {
  const d = ms(a) - ms(b);
  if (d !== 0) return d;
  return a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;
}

function num(v: unknown): number | undefined {
  return typeof v === "number" ? v : undefined;
}

function bool(v: unknown): boolean | undefined {
  return typeof v === "boolean" ? v : undefined;
}

function accountToken(v: unknown): string | undefined {
  return typeof v === "string" && ACCOUNT_RE.test(v) ? v : undefined;
}

interface Spec {
  check: Check;
  title: string;
  conditionKeys: readonly string[];
  mode: "state" | "log";
  account: AccountId;
  region?: string;
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  internet?: VerifiedFact<boolean>;
  externalPrincipal?: VerifiedFact<boolean>;
  notes?: readonly string[];
  state?: "UNOBSERVED";
  floor?: Sev;
  ceiling?: Sev;
}

function build(rule: Rule, ctx: RuleCtx, spec: Spec): Finding {
  const notes = (spec.notes ?? []).filter((n) => n.length > 0);
  const prov = citationProvenance(ctx, spec.evidence, RULE_ID);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor ?? "critical",
    ceiling: spec.ceiling ?? rule.band[1],
    band: rule.band,
    ...(spec.internet === undefined ? {} : { internet: spec.internet }),
    ...(spec.externalPrincipal === undefined ? {} : { externalPrincipal: spec.externalPrincipal }),
    basis: [verified("reach", `v008_${spec.check}`, true, prov)],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: spec.mode,
    title: spec.title,
    account: spec.account,
    floor: graded.floor,
    ceiling: graded.ceiling,
    ...(spec.region !== undefined ? { region: spec.region } : {}),
    resources: spec.resources,
    evidence: spec.evidence,
    facts: { ...spec.facts, check: spec.check, check_source: CHECKS[spec.check] },
    attack: { attck: ["T1537", "T1530"], sources: [...rule.sources] },
    exposure: graded.exposure,
    ...(notes.length > 0 ? { coverage_note: notes.join("; ") } : {}),
  });
  return spec.state === undefined ? f : { ...f, state: spec.state };
}

function stateKeys(check: Check, record: EvidenceRecord): string[] {
  return [`check:${check}`, `eid:${record.eid}`];
}

function logKeys(check: Check, principal: KeyedHash, subject: string, event?: string): string[] {
  const keys = [`check:${check}`, `p:${principal}`, `s:${subject}`];
  if (check === "copy_export_event" && event) keys.push(`event:${event}`);
  return keys;
}

function shareFacts(s: ShareSummary, org: OrgSet): Facts {
  return {
    public: s.public,
    targets: s.targets,
    org_accounts: s.org,
    known_external_accounts: s.known_external,
    external_accounts: s.external,
    unknown_accounts: s.unknown,
    org_set: org.source,
  };
}

function shareExposure(
  ctx: RuleCtx,
  s: ShareSummary,
  record: EvidenceRecord,
): { internet: VerifiedFact<boolean>; externalPrincipal: VerifiedFact<boolean> } {
  return {
    internet: ctx.facts.reach.internet(s.public, record.kind, record.observed_at, [record.eid]),
    externalPrincipal: ctx.facts.reach.externalPrincipal(s.external > 0, record.kind, record.observed_at, [record.eid]),
  };
}

// ---- DT-04 state: sharing permissions ----

function ebsSnapshotShared(rule: Rule, ctx: RuleCtx, org: OrgSet, states: BlockStates): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("ec2.snapshot")].sort(byEid)) {
    if (!usable(ctx, record)) continue;
    const m = SnapshotMaterial.safeParse(record.material);
    if (!m.success) continue;
    const perms = m.data.CreateVolumePermissions;
    const s = summarise(
      perms.some((p) => p.Group === "all"),
      perms.flatMap((p) => (p.UserId === undefined ? [] : [p.UserId])),
      org,
      record.source.account,
    );
    if (!flagged(s)) continue;
    const facts = shareFacts(s, org);
    if (m.data.Encrypted !== undefined) facts.encrypted = m.data.Encrypted;
    // The region's guard rail beside the public share it should have stopped; unread is said, never assumed off.
    const guard = states.get(scopeKey(record.source.account, record.source.region))?.state;
    if (s.public) facts.block_public_access = guard ?? "unobserved";
    out.push(
      build(rule, ctx, {
        check: "ebs_snapshot_shared",
        title: s.public ? TITLES.ebs_public : s.external > 0 ? TITLES.ebs_external : TITLES.share_unknown,
        conditionKeys: stateKeys("ebs_snapshot_shared", record),
        mode: "state",
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, presentFields(record, ["material.CreateVolumePermissions", "material.Encrypted"]))],
        facts,
        ...shareExposure(ctx, s, record),
        notes: [s.public && guard === undefined ? BPA_REGION_NOTE : "", s.unknown > 0 ? ORG_NOTE : ""],
      }),
    );
  }
  return out;
}

function amiShared(rule: Rule, ctx: RuleCtx, org: OrgSet): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("ec2.image")].sort(byEid)) {
    if (!usable(ctx, record)) continue;
    const m = ImageMaterial.safeParse(record.material);
    if (!m.success) continue;
    const perms = m.data.LaunchPermissions;
    const s = summarise(
      m.data.Public === true || perms.some((p) => p.Group === "all"),
      perms.flatMap((p) => (p.UserId === undefined ? [] : [p.UserId])),
      org,
      record.source.account,
    );
    if (!flagged(s)) continue;
    out.push(
      build(rule, ctx, {
        check: "ami_shared",
        title: s.public ? TITLES.ami_public : s.external > 0 ? TITLES.ami_external : TITLES.share_unknown,
        conditionKeys: stateKeys("ami_shared", record),
        mode: "state",
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, presentFields(record, ["material.LaunchPermissions", "material.Public"]))],
        facts: shareFacts(s, org),
        ...shareExposure(ctx, s, record),
        notes: [s.unknown > 0 ? ORG_NOTE : ""],
      }),
    );
  }
  return out;
}

function rdsSnapshotShared(rule: Rule, ctx: RuleCtx, org: OrgSet): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("rds.snapshot")].sort(byEid)) {
    if (!usable(ctx, record)) continue;
    const m = RdsSnapshotMaterial.safeParse(record.material);
    if (!m.success) continue;
    const s = summarise(
      m.data.Restore.includes("all"),
      m.data.Restore.filter((v) => v !== "all"),
      org,
      record.source.account,
    );
    if (!flagged(s)) continue;
    const facts = shareFacts(s, org);
    if (m.data.Encrypted !== undefined) facts.encrypted = m.data.Encrypted;
    out.push(
      build(rule, ctx, {
        check: "rds_snapshot_shared",
        title: s.public
          ? TITLES.rds_snapshot_public
          : s.external > 0
            ? TITLES.rds_snapshot_external
            : TITLES.share_unknown,
        conditionKeys: stateKeys("rds_snapshot_shared", record),
        mode: "state",
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, presentFields(record, ["material.Restore", "material.Encrypted"]))],
        facts,
        ...shareExposure(ctx, s, record),
        notes: [s.unknown > 0 ? ORG_NOTE : ""],
      }),
    );
  }
  return out;
}

// ---- DT-04 state: the block-public-access guard rail ----

interface BlockRead {
  record: EvidenceRecord;
  state: BlockState;
}
type BlockStates = ReadonlyMap<string, BlockRead>;

const scopeKey = (account: string, region: string) => factKey("ec2.snapshot_block_public_access", account, region, "");

// The regions whose state was read: a usable ec2 receipt (I9) and a record carrying a `State` the spec knows. A record
// without one — an enum value newer than this build — is a region not read, never a region blocked.
function blockStatesOf(ctx: RuleCtx): Map<string, BlockRead> {
  const out = new Map<string, BlockRead>();
  for (const record of [...ctx.snapshot.byKind("ec2.snapshot_block_public_access")].sort(byEid)) {
    if (!usable(ctx, record)) continue;
    const m = BlockPublicAccessMaterial.safeParse(record.material);
    if (!m.success || m.data.State === undefined) continue;
    out.set(scopeKey(record.source.account, record.source.region), { record, state: m.data.State });
  }
  return out;
}

const BPA_CITED_MAX = 25;
const BPA_FIELDS: readonly FieldPath[] = ["material.State"];

interface AccountSnapshots {
  total: number;
  // The first snapshot of each region by eid: the anchor of the UNOBSERVED form.
  byRegion: Map<string, EvidenceRecord>;
}

function snapshotsByAccount(ctx: RuleCtx): Map<AccountId, AccountSnapshots> {
  const out = new Map<AccountId, AccountSnapshots>();
  for (const record of [...ctx.snapshot.byKind("ec2.snapshot")].sort(byEid)) {
    if (!usable(ctx, record)) continue;
    const acct = out.get(record.source.account) ?? { total: 0, byRegion: new Map() };
    out.set(record.source.account, acct);
    acct.total += 1;
    if (!acct.byRegion.has(record.source.region)) acct.byRegion.set(record.source.region, record);
  }
  return out;
}

// The setting is one per region and an estate reads seventeen of them per account, so it is one finding per account
// (V-013a's defaults shape).
function blockPublicAccessWeak(
  rule: Rule,
  ctx: RuleCtx,
  account: AccountId,
  reads: readonly BlockRead[],
  snapshots: AccountSnapshots | undefined,
): Finding | null {
  const weak = reads.filter((r) => r.state !== "block-all-sharing").sort((a, b) => byEid(a.record, b.record));
  if (weak.length === 0) return null;
  const unblocked = weak.filter((r) => r.state === "unblocked");
  const populated = unblocked.filter((r) => snapshots?.byRegion.has(r.record.source.region) === true).length;
  const cited = weak.slice(0, BPA_CITED_MAX);
  return build(rule, ctx, {
    check: "block_public_access",
    title: unblocked.length > 0 ? TITLES.block_public_access_unblocked : TITLES.block_public_access_new_only,
    conditionKeys: ["check:block_public_access", `acct:${account}`],
    mode: "state",
    account,
    floor: populated > 0 ? "medium" : "low",
    ceiling: "medium",
    resources: cited.map((r) => resourceOf(r.record)),
    evidence: cited.map((r) => cite(r.record, [...BPA_FIELDS])),
    facts: {
      regions_read: reads.length,
      regions_unblocked: unblocked.length,
      regions_unblocked_with_snapshots: populated,
      regions_block_new_only: weak.length - unblocked.length,
      ...(weak.length > cited.length ? { evidence_joined: weak.length, evidence_truncated: true } : {}),
    },
  });
}

// No region of the account left a state to read — the action denied everywhere, or every answer in a shape this build
// does not know — while the account owns snapshots, the objects the setting governs.
function blockPublicAccessUnobserved(
  rule: Rule,
  ctx: RuleCtx,
  account: AccountId,
  snapshots: AccountSnapshots,
): Finding {
  const anchors = [...snapshots.byRegion.values()].sort(byEid);
  return build(rule, ctx, {
    check: "block_public_access",
    title: TITLES.block_public_access_unobserved,
    conditionKeys: ["check:block_public_access", `acct:${account}`],
    mode: "state",
    account,
    floor: "medium",
    ceiling: "medium",
    resources: anchors.map(resourceOf),
    evidence: anchors.map((r) => cite(r, presentFields(r, ["material.Encrypted", "material.State"]))),
    facts: {
      collector: "ec2",
      api: "ec2:GetSnapshotBlockPublicAccessState",
      observed: false,
      regions: anchors.length,
      snapshots: snapshots.total,
    },
    notes: [BPA_ACCOUNT_NOTE],
    state: "UNOBSERVED",
  });
}

function blockPublicAccess(rule: Rule, ctx: RuleCtx, states: BlockStates): Finding[] {
  const snapshots = snapshotsByAccount(ctx);
  const reads = new Map<AccountId, BlockRead[]>();
  for (const read of states.values()) {
    const account = read.record.source.account;
    reads.set(account, [...(reads.get(account) ?? []), read]);
  }
  const out: Finding[] = [];
  for (const account of [...new Set([...reads.keys(), ...snapshots.keys()])].sort()) {
    const read = reads.get(account);
    const owned = snapshots.get(account);
    const f =
      read !== undefined
        ? blockPublicAccessWeak(rule, ctx, account, read, owned)
        : owned !== undefined
          ? blockPublicAccessUnobserved(rule, ctx, account, owned)
          : null;
    if (f !== null) out.push(f);
  }
  return out;
}

// ---- NW-02 state: RDS publicly accessible ----

// policy.assets.public_by_design entries arrive keyed the way the evidence is (PolicyView.public_by_design_h), so the
// database's ARN hash decides membership; the −1 is calibration's (policy/allowlists.ts), never taken here, and a
// listed database still stands on the board (I7).
function rdsPublic(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const entries = ctx.policy.policy.assets.public_by_design.length;
  for (const kind of ["rds.instance", "rds.cluster"] as const) {
    for (const record of [...ctx.snapshot.byKind(kind)].sort(byEid)) {
      if (!usable(ctx, record)) continue;
      const m = DatabaseMaterial.safeParse(record.material);
      if (!m.success || m.data.PubliclyAccessible !== true) continue;
      const arnH = m.data.DBInstanceArn_h ?? m.data.DBClusterArn_h;
      const facts: Facts = { resource_kind: kind, publicly_accessible: true, public_by_design_entries: entries };
      const undecided = entries > 0 && arnH === undefined;
      if (undecided) facts.public_by_design_decided = false;
      else
        facts.public_by_design =
          entries > 0 && arnH !== undefined && isVerifiedTrue(ctx.facts.ownership.publicByDesign(record, arnH));
      out.push(
        build(rule, ctx, {
          check: "rds_public",
          title: TITLES.rds_public,
          conditionKeys: stateKeys("rds_public", record),
          mode: "state",
          account: record.source.account,
          region: record.source.region,
          resources: [resourceOf(record)],
          evidence: [cite(record, ["material.PubliclyAccessible"])],
          facts,
          internet: ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]),
          notes: [undecided ? PBD_NOTE : ""],
        }),
      );
    }
  }
  return out;
}

// ---- log clauses ----

interface AddShape {
  add: boolean;
  public: boolean;
  count: number;
  accounts: string[];
  // The recipients came as the flat lists of users and groups. Other kinds of recipient have flat lists of their own,
  // which the normaliser does not keep, so the count is not known to be whole.
  flat: boolean;
}

// Position zero uses the original scalar key. Later recipients have indexed keys in the same request.
function shareAccounts(e: EventRecord, prefix: string): string[] {
  const names = prefix === "valuesToAdd" ? ["valuesToAdd.account"] : [`${prefix}.userId`, "userIds.account"];
  const accounts: string[] = [];
  for (const [key, value] of Object.entries(e.request)) {
    if (!names.includes(key.replace(/\.\d+$/, ""))) continue;
    const account = accountToken(value);
    if (account !== undefined) accounts.push(account);
  }
  return accounts;
}

function addShapeOf(e: EventRecord): AddShape | null {
  const r = e.request;
  const prefix =
    e.event_name === "ModifySnapshotAttribute"
      ? "createVolumePermission.add"
      : e.event_name === "ModifyImageAttribute"
        ? "launchPermission.add"
        : "valuesToAdd";
  const ec2 = prefix !== "valuesToAdd";
  const flat = ec2 ? (num(r["userIds.count"]) ?? 0) + (num(r["groupNames.count"]) ?? 0) : 0;
  const count = (num(r[`${prefix}.count`]) ?? 0) + flat;
  const isPublic = bool(r[`${prefix}.public`]) === true || (ec2 && bool(r["groupNames.public"]) === true);
  const first = accountToken(
    r[`${prefix}.userId`] ?? r[`${prefix}.account`] ?? (ec2 ? r["userIds.account"] : undefined),
  );
  const op = r.operationType;
  if (op === "remove") return null;
  const accounts = count === 1 && first !== undefined ? [first] : shareAccounts(e, prefix);
  const add = op === "add" || count > 0 || isPublic || accounts.length > 0;
  return add ? { add, public: isPublic, count, accounts, flat: flat > 0 } : null;
}

interface LogGroup {
  principal: KeyedHash;
  subject: string;
  subject_h?: KeyedHash;
  events: EventRecord[];
}

function subjectOf(e: EventRecord): { subject: string; subject_h?: KeyedHash } {
  const first = e.resources[0];
  return first === undefined ? { subject: e.tid } : { subject: first.arn_h, subject_h: first.arn_h };
}

function groupEvents(check: Check, events: readonly EventRecord[]): LogGroup[] {
  const groups = new Map<string, LogGroup>();
  for (const e of [...events].sort(byTime)) {
    const principal = principalKey(e);
    const { subject, subject_h } = subjectOf(e);
    const key = logKeys(check, principal, subject, e.event_name).join("|");
    const g = groups.get(key);
    if (g !== undefined) {
      g.events.push(e);
      continue;
    }
    groups.set(key, { principal, subject, ...(subject_h !== undefined ? { subject_h } : {}), events: [e] });
  }
  return [...groups.values()];
}

function logFacts(ctx: RuleCtx, g: LogGroup, first: EventRecord): Facts {
  const facts: Facts = {
    event: first.event_name,
    events: g.events.length,
    ...lastCallOf(g.events),
    principal_h: g.principal,
    principal_type: first.principal.type,
    in_org_principal: first.principal.in_org,
    cross_account_principal: crossAccount(ctx, first),
    deployer: first.principal.is_deployer,
  };
  if (g.subject_h !== undefined) facts.subject_h = g.subject_h;
  else facts.anchor_tid = g.subject;
  return facts;
}

function eventCitations(events: readonly EventRecord[], fields: FieldPath[]): EvidenceCitation[] {
  return events.map((e) => citeEvent(e, fields));
}

function eventResources(events: readonly EventRecord[]): FindingResource[] {
  const seen = new Set<string>();
  const out: FindingResource[] = [];
  for (const e of events) {
    for (const r of e.resources) {
      if (seen.has(r.arn_h)) continue;
      seen.add(r.arn_h);
      out.push({ handle: r.handle, type: r.type, asset_class: "none" });
    }
  }
  return out;
}

function shareEvents(rule: Rule, ctx: RuleCtx, org: OrgSet): Finding[] {
  const events = ctx.events.filter(
    (e) =>
      (e.event_source === EC2_SOURCE || e.event_source === RDS_SOURCE) &&
      SHARE_EVENTS.has(e.event_name) &&
      succeeded(e) &&
      !e.principal.is_deployer &&
      addShapeOf(e) !== null,
  );
  const out: Finding[] = [];
  for (const g of groupEvents("share_event", events)) {
    const first = g.events[0] as EventRecord;
    const shapes = g.events.map((e) => addShapeOf(e) as AddShape);
    const isPublic = shapes.some((s) => s.public);
    const targets = shapes.reduce((n, s) => n + s.count, 0);
    const named = shapes.flatMap((s) => s.accounts);
    const memberships = named.map((id) => org.classify(id, first.account));
    const external = memberships.filter((m) => m === "external").length;
    const unknown = memberships.filter((m) => m === "unknown").length;
    const facts: Facts = {
      ...logFacts(ctx, g, first),
      public: isPublic,
      targets,
      targets_classified: named.length,
      external_accounts: external,
      unknown_accounts: unknown,
      org_set: org.source,
    };
    facts.target_org =
      (["external", "unknown", "known_external", "org"] as const).find((m) => memberships.includes(m)) ?? "unspecified";
    const callerOut = ctx.facts.ownership.callerOutsideOrg(first);
    out.push(
      build(rule, ctx, {
        check: "share_event",
        ...(!isPublic &&
        // Every recipient the request counted is an account it named, and each is in the organization. A recipient that is
        // a group, an organization or a unit is counted without an account, and stays Critical.
        shapes.every((s) => s.count > 0 && s.count === s.accounts.length && (!s.flat || s.count === 1)) &&
        memberships.every((m) => m === "org") &&
        callerOut.value === false
          ? ({ floor: "low", ceiling: "high" } as const)
          : {}),
        title: TITLES.share_event,
        conditionKeys: logKeys("share_event", g.principal, g.subject),
        mode: "log",
        account: first.account,
        region: first.region,
        resources: eventResources(g.events),
        evidence: eventCitations(g.events, ["event_name", "principal.is_deployer", "request"]),
        facts,
        internet: ctx.facts.reach.internet(isPublic, "cloudtrail.event", first.time, [first.tid], "event"),
        externalPrincipal: ctx.facts.reach.externalPrincipal(
          external > 0 || isVerifiedTrue(callerOut),
          "cloudtrail.event",
          first.time,
          [first.tid],
          "event",
        ),
        notes: [unknown > 0 ? ORG_NOTE : ""],
      }),
    );
  }
  return out;
}

function copyExportEvents(rule: Rule, ctx: RuleCtx, chains: readonly Finding[]): Finding[] {
  const keyed = new Set(chains.filter((f) => f.facts.key_resolved).flatMap((f) => f.evidence.map((c) => c.ref)));
  const events = ctx.events.filter((e) => {
    if (!succeeded(e) || e.principal.is_deployer) return false;
    if (e.event_source === RDS_SOURCE && COPY_EXPORT_EVENTS.has(e.event_name)) return true;
    return e.event_source === EC2_SOURCE && e.event_name === "CopySnapshot" && crossAccount(ctx, e);
  });
  const out: Finding[] = [];
  for (const g of groupEvents("copy_export_event", events)) {
    const first = g.events[0] as EventRecord;
    const publiclyAccessible = g.events.some((e) => bool(e.request.publiclyAccessible) === true);
    const operation =
      first.event_name === "StartExportTask"
        ? "export"
        : first.event_name === "RestoreDBInstanceFromDBSnapshot" || first.event_name === "RestoreDBClusterFromSnapshot"
          ? "restore"
          : "copy";
    const outside = g.events.some((e) => {
      const membership = ctx.facts.ownership.callerOutsideOrg(e);
      return isVerifiedTrue(membership) || (membership.status === "unknown" && e.principal.account !== e.account);
    });
    const corroborated = g.events.some((e) =>
      ctx.events.some(
        (share) =>
          SHARE_EVENTS.has(share.event_name) &&
          succeeded(share) &&
          share.account === e.account &&
          principalKey(share) === g.principal &&
          share.region === e.region &&
          addShapeOf(share)?.public === true &&
          Math.abs(ms(e) - ms(share)) <= 15 * 60_000,
      ),
    );
    const critical = publiclyAccessible || outside || corroborated || g.events.some((e) => keyed.has(e.tid));
    if (
      !critical &&
      operation === "copy" &&
      g.events.every((e) => !crossAccount(ctx, e) && (e.invoked_by === "backup.amazonaws.com" || e.principal.slr))
    )
      continue;
    const facts: Facts = {
      ...logFacts(ctx, g, first),
      operation,
      destination: publiclyAccessible ? "public" : "unknown",
      publicly_accessible: publiclyAccessible,
      public_share_nearby: corroborated,
    };
    const destination = g.events.find((e) => typeof e.request.destinationRegion === "string");
    if (destination !== undefined)
      facts.destination_region_differs = destination.request.destinationRegion !== first.region;
    const encrypted = g.events.find((e) => bool(e.request.encrypted) !== undefined);
    if (encrypted !== undefined) facts.encrypted = bool(encrypted.request.encrypted) === true;
    out.push(
      build(rule, ctx, {
        check: "copy_export_event",
        title: TITLES.copy_export_event,
        conditionKeys: logKeys("copy_export_event", g.principal, g.subject, first.event_name),
        ...(!critical ? ({ floor: operation === "export" ? "medium" : "low", ceiling: "high" } as const) : {}),
        mode: "log",
        account: first.account,
        region: first.region,
        resources: eventResources(g.events),
        evidence: eventCitations(g.events, ["event_name", "principal.is_deployer", "request"]),
        facts,
        internet: ctx.facts.reach.internet(publiclyAccessible, "cloudtrail.event", first.time, [first.tid], "event"),
        externalPrincipal: ctx.facts.ownership.callerOutsideOrg(first),
      }),
    );
  }
  return out;
}

// `ModifyDBInstance(publiclyAccessible)` carries no deployer qualifier in the row: any principal; the deployer modifier
// (I7) is decided downstream from the cited event.
function rdsPublicEvents(rule: Rule, ctx: RuleCtx): Finding[] {
  const events = ctx.events.filter(
    (e) =>
      e.event_source === RDS_SOURCE &&
      e.event_name === "ModifyDBInstance" &&
      succeeded(e) &&
      bool(e.request.publiclyAccessible) === true,
  );
  const out: Finding[] = [];
  for (const g of groupEvents("rds_public_event", events)) {
    const first = g.events[0] as EventRecord;
    out.push(
      build(rule, ctx, {
        check: "rds_public_event",
        title: TITLES.rds_public_event,
        conditionKeys: logKeys("rds_public_event", g.principal, g.subject),
        mode: "log",
        account: first.account,
        region: first.region,
        resources: eventResources(g.events),
        evidence: eventCitations(g.events, ["event_name", "principal.is_deployer", "request.publiclyAccessible"]),
        facts: { ...logFacts(ctx, g, first), publicly_accessible: true },
        internet: ctx.facts.reach.internet(true, "cloudtrail.event", first.time, [first.tid], "event"),
        externalPrincipal: ctx.facts.ownership.callerOutsideOrg(first),
      }),
    );
  }
  return out;
}

// The key a CreateKey event created: CloudTrail lists it under resources as AWS::KMS::Key; with one resource of another
// type the entry is still the key.
function createdKeyOf(e: EventRecord): KeyedHash | undefined {
  const typed = e.resources.find((r) => KMS_KEY_RESOURCE_RE.test(r.type));
  if (typed !== undefined) return typed.arn_h;
  return e.resources.length === 1 ? e.resources[0]?.arn_h : undefined;
}

function keyUses(ctx: RuleCtx, key: KeyedHash): EvidenceRecord[] {
  const out: EvidenceRecord[] = [];
  for (const record of ctx.snapshot.byKind("rds.snapshot")) {
    const m = RdsSnapshotMaterial.safeParse(record.material);
    if (m.success && m.data.KmsKeyId_h === key && usable(ctx, record)) out.push(record);
  }
  for (const record of ctx.snapshot.byKind("rds.export_task")) {
    const m = ExportTaskMaterial.safeParse(record.material);
    if (m.success && m.data.KmsKeyId_h === key && usable(ctx, record)) out.push(record);
  }
  return out.sort(byEid);
}

function keyRecordOf(ctx: RuleCtx, key: KeyedHash): EvidenceRecord | undefined {
  return [...ctx.snapshot.byKind("kms.key")].sort(byEid).find((record) => {
    const m = KeyMaterial.safeParse(record.material);
    return m.success && m.data.Arn_h === key && usable(ctx, record);
  });
}

// CreateKey by a non-deployer, then CopyDBSnapshot/StartExportTask by the same principal with that key: the key is
// joined through the kms.key record's Arn_h and proven "with that key" by a snapshot or export task encrypted under it.
function createKeyChains(rule: Rule, ctx: RuleCtx): Finding[] {
  const creates = ctx.events
    .filter(
      (e) => e.event_source === KMS_SOURCE && e.event_name === "CreateKey" && succeeded(e) && !e.principal.is_deployer,
    )
    .sort(byTime);
  const out: Finding[] = [];
  for (const create of creates) {
    const principal = principalKey(create);
    const followUps = ctx.events
      .filter(
        (e) =>
          e.event_source === RDS_SOURCE &&
          KEY_FOLLOW_UPS.has(e.event_name) &&
          succeeded(e) &&
          principalKey(e) === principal &&
          ms(e) > ms(create),
      )
      .sort(byTime);
    if (followUps.length === 0) continue;
    const key = createdKeyOf(create);
    const uses = key === undefined ? [] : keyUses(ctx, key);
    if (key !== undefined && uses.length === 0) continue;
    const keyRecord = key === undefined ? undefined : keyRecordOf(ctx, key);
    const firstUse = followUps[0] as EventRecord;
    const facts: Facts = {
      event: "CreateKey",
      events: 1 + followUps.length,
      ...lastCallOf([create, ...followUps]),
      principal_h: principal,
      principal_type: create.principal.type,
      in_org_principal: create.principal.in_org,
      cross_account_principal: crossAccount(ctx, create),
      deployer: false,
      key_resolved: key !== undefined,
      key_record_observed: keyRecord !== undefined,
      key_uses: uses.length,
      follow_ups: followUps.length,
      minutes_to_first_use: Math.round((Date.parse(firstUse.time) - Date.parse(create.time)) / 60000),
    };
    if (key !== undefined) facts.subject_h = key;
    else facts.anchor_tid = create.tid;
    const keyManager = keyRecord === undefined ? undefined : KeyMaterial.safeParse(keyRecord.material);
    if (keyManager?.success && keyManager.data.KeyManager !== undefined) facts.key_manager = keyManager.data.KeyManager;
    const evidence: EvidenceCitation[] = [
      citeEvent(create, ["event_name", "principal.is_deployer", "resources"]),
      ...eventCitations(followUps, ["event_name", "principal.is_deployer", "request"]),
      ...(keyRecord === undefined
        ? []
        : [cite(keyRecord, presentFields(keyRecord, ["material.Arn_h", "material.KeyManager"]))]),
      ...uses.map((r) => cite(r, ["material.KmsKeyId_h"])),
    ];
    const resources: FindingResource[] = [
      ...eventResources([create, ...followUps]),
      ...(keyRecord === undefined ? [] : [resourceOf(keyRecord)]),
      ...uses.map(resourceOf),
    ];
    out.push(
      build(rule, ctx, {
        check: "create_key_chain",
        title: TITLES.create_key_chain,
        conditionKeys: logKeys("create_key_chain", principal, key ?? create.tid),
        mode: "log",
        account: create.account,
        region: create.region,
        resources,
        evidence,
        facts,
        externalPrincipal: ctx.facts.ownership.callerOutsideOrg(create),
        notes: [key === undefined ? "CreateKey event names no key resource: key join unresolved" : ""],
      }),
    );
  }
  return out;
}

// ---- EXPOSED_THEN_REVERTED ----

// What reverts an exposure write, as source|name keys of the `exposure` family: the opener maps to the closer.
const s3 = (n: string): EventKey => eventKey("s3.amazonaws.com", n);
const TOGGLES: readonly (readonly [EventKey, EventKey])[] = [
  [s3("DeleteBucketPublicAccessBlock"), s3("PutBucketPublicAccessBlock")],
  [s3("DeleteAccountPublicAccessBlock"), s3("PutAccountPublicAccessBlock")],
];
// Opener → closer.
export const EXPOSURE_INVERSES: ReadonlyMap<EventKey, EventKey> = new Map(TOGGLES);
const CLOSES: ReadonlyMap<EventKey, readonly EventKey[]> = (() => {
  const m = new Map<EventKey, EventKey[]>();
  for (const [opener, closer] of EXPOSURE_INVERSES) m.set(closer, [...(m.get(closer) ?? []), opener]);
  return m;
})();
// Whole-setting writes whose values the request allowlist does not keep: no pair of them proves an exposure was opened
// and closed, so none is paired.
export const UNPROVEN_REWRITES: ReadonlySet<EventKey> = new Set([
  s3("PutBucketPolicy"),
  s3("PutBucketAcl"),
  s3("PutAccessPointPolicy"),
  eventKey("ec2.amazonaws.com", "ModifySecurityGroupRules"),
  eventKey("lambda.amazonaws.com", "UpdateFunctionUrlConfig"),
  eventKey("kms.amazonaws.com", "PutKeyPolicy"),
  eventKey("secretsmanager.amazonaws.com", "PutResourcePolicy"),
  eventKey("ecr.amazonaws.com", "SetRepositoryPolicy"),
  eventKey("sqs.amazonaws.com", "SetQueueAttributes"),
  eventKey("sns.amazonaws.com", "SetTopicAttributes"),
  eventKey("backup.amazonaws.com", "PutBackupVaultAccessPolicy"),
]);
// Exposure writes whose inverse (a revoke, remove, delete or disassociate) is in no lookup family, so no pair of them
// can be seen until the family carries the inverse.
export const UNPAIRED_EXPOSURE: ReadonlySet<EventKey> = new Set([
  eventKey("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"),
  eventKey("lambda.amazonaws.com", "AddPermission"),
  eventKey("lambda.amazonaws.com", "CreateFunctionUrlConfig"),
  eventKey("kms.amazonaws.com", "CreateGrant"),
  eventKey("sns.amazonaws.com", "AddPermission"),
  eventKey("ram.amazonaws.com", "CreateResourceShare"),
  eventKey("ram.amazonaws.com", "AssociateResourceShare"),
]);
// Account-level public-access-block writes: the account is the resource when the record names none.
const ACCOUNT_LEVEL: ReadonlySet<EventKey> = new Set([
  s3("DeleteAccountPublicAccessBlock"),
  s3("PutAccountPublicAccessBlock"),
]);
export const REVERT_WINDOW_MS = 24 * 3_600_000;

function keyOf(e: EventRecord): EventKey {
  return eventKey(e.event_source, e.event_name);
}

// An exposure write this clause can pair: one half of a toggle.
function pairable(e: EventRecord): boolean {
  if (!succeeded(e) || familyOf(e.event_source, e.event_name) !== "exposure") return false;
  const k = keyOf(e);
  return EXPOSURE_INVERSES.has(k) || CLOSES.has(k);
}

// The resource a pair must share: the first named resource, or the account for an account-level write that names none.
// Anything else is unpairable: two writes with no resource are never guessed to be on the same one.
function exposureSubject(e: EventRecord): { subject: string; subject_h?: KeyedHash } | null {
  const first = e.resources[0];
  if (first !== undefined) return { subject: `r:${first.arn_h}`, subject_h: first.arn_h };
  return ACCOUNT_LEVEL.has(keyOf(e)) ? { subject: `acct:${e.account}` } : null;
}

interface RevertPair {
  opener: EventRecord;
  closer: EventRecord;
}

// Per subject in time order, each closer pairs with the latest earlier opener it reverts within 24 hours.
function revertPairs(
  events: readonly EventRecord[],
): { subject: string; subject_h?: KeyedHash; pairs: RevertPair[] }[] {
  const bySubject = new Map<string, { subject: string; subject_h?: KeyedHash; events: EventRecord[] }>();
  for (const e of [...events].sort(byTime)) {
    const s = exposureSubject(e);
    if (s === null) continue;
    const key = `${e.account}|${s.subject}`;
    const g = bySubject.get(key) ?? { ...s, events: [] };
    g.events.push(e);
    bySubject.set(key, g);
  }
  const out: { subject: string; subject_h?: KeyedHash; pairs: RevertPair[] }[] = [];
  for (const g of bySubject.values()) {
    const pairs: RevertPair[] = [];
    g.events.forEach((closer, i) => {
      const openers = CLOSES.get(keyOf(closer));
      if (openers === undefined) return;
      for (let j = i - 1; j >= 0; j--) {
        const opener = g.events[j] as EventRecord;
        if (ms(closer) - ms(opener) > REVERT_WINDOW_MS) break;
        if (openers.includes(keyOf(opener))) {
          pairs.push({ opener, closer });
          break;
        }
      }
    });
    if (pairs.length > 0)
      out.push({ subject: g.subject, ...(g.subject_h !== undefined ? { subject_h: g.subject_h } : {}), pairs });
  }
  return out;
}

function exposedThenReverted(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const s of revertPairs(ctx.events.filter(pairable))) {
    // One finding per (opener principal, resource), the key every log clause of this rule uses.
    const byPrincipal = new Map<KeyedHash, RevertPair[]>();
    for (const p of s.pairs) {
      const k = principalKey(p.opener);
      byPrincipal.set(k, [...(byPrincipal.get(k) ?? []), p]);
    }
    for (const [principal, pairs] of byPrincipal) {
      const first = pairs[0] as RevertPair;
      const seen = new Set<string>();
      const cited: EventRecord[] = [];
      for (const e of pairs.flatMap((p) => [p.opener, p.closer])) {
        if (seen.has(e.tid)) continue;
        seen.add(e.tid);
        cited.push(e);
      }
      const subjectKey = s.subject_h ?? s.subject;
      const facts: Facts = {
        event: first.opener.event_name,
        revert_event: first.closer.event_name,
        pair: "toggle",
        pairs: pairs.length,
        events: cited.length,
        ...lastCallOf(cited),
        minutes_to_revert: Math.round((ms(first.closer) - ms(first.opener)) / 60_000),
        principal_h: principal,
        same_principal: principalKey(first.closer) === principal,
        deployer: first.opener.principal.is_deployer,
      };
      if (s.subject_h !== undefined) facts.subject_h = s.subject_h;
      else facts.account_level = true;
      out.push(
        build(rule, ctx, {
          check: "exposed_then_reverted",
          title: TITLES.exposed_then_reverted,
          conditionKeys: logKeys("exposed_then_reverted", principal, subjectKey),
          mode: "log",
          account: first.opener.account,
          region: first.opener.region,
          resources: eventResources(cited),
          evidence: eventCitations(cited, ["event_name", "principal.is_deployer"]),
          facts,
          floor: "high",
          ceiling: "high",
        }),
      );
    }
  }
  return out;
}

// ---- rule ----

const STATE_CHECKS: ReadonlySet<string> = new Set([
  "ebs_snapshot_shared",
  "ami_shared",
  "rds_snapshot_shared",
  "rds_public",
]);

const NEEDS: RuleNeed[] = [
  "ec2.snapshot",
  "ec2.image",
  "ec2.snapshot_block_public_access",
  "rds.snapshot",
  "rds.instance",
  "rds.cluster",
  "rds.export_task",
  "kms.key",
  "ev:snapshot",
  "ev:exposure",
];

// Per-check needs: each check names the kinds it reads, so a kind unread in one account holds only the checks that read
// it there (I11).
const EVENTS = eventNeeds(NEEDS);
export const CHECK_DECLS: readonly CheckDecl[] = [
  { id: "share_event", mode: "log", needs: EVENTS },
  { id: "copy_export_event", mode: "log", needs: EVENTS },
  { id: "exposed_then_reverted", mode: "log", needs: EVENTS },
  { id: "rds_public_event", mode: "log", needs: EVENTS },
  { id: "create_key_chain", mode: "log", needs: ["rds.snapshot", "rds.export_task", "kms.key", ...EVENTS] },
  { id: "ebs_snapshot_shared", mode: "state", needs: ["ec2.snapshot", "ec2.snapshot_block_public_access"] },
  { id: "ami_shared", mode: "state", needs: ["ec2.image"] },
  { id: "rds_snapshot_shared", mode: "state", needs: ["rds.snapshot"] },
  { id: "block_public_access", mode: "state", needs: ["ec2.snapshot_block_public_access", "ec2.snapshot"] },
  { id: "rds_public", mode: "state", needs: ["rds.instance", "rds.cluster"] },
];

export const V008: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Snapshot and export exfiltration",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "log"],
  // MEDIUM and LOW are the block-public-access guard rail alone; every other clause states its CRITICAL floor.
  band: ["low", "critical"],
  sources: ["aws DT-04", "aws NW-02", "aws DT-05", "attck T1537", "attck T1530"],
  needs: NEEDS,
  checkFact: "check",
  checks: CHECK_DECLS,
  eventWatch: [...EVENT_FAMILIES.snapshot, ...EVENT_FAMILIES.exposure],
  remediation: "R-06",
  fixtures: {
    positive: [
      "fixtures/rules/V-008/pos/snapshots-shared-out-of-org.json",
      "fixtures/rules/V-008/pos/block-public-access-guard-rail.json",
      "fixtures/rules/V-008/pos/share-copy-export-events.json",
      "fixtures/rules/V-008/pos/create-key-then-export-with-key.json",
      "fixtures/rules/V-008/pos/rds-public-and-public-by-design.json",
      "fixtures/rules/V-008/pos/exposed-then-reverted.json",
    ],
    negative: ["fixtures/rules/V-008/neg/in-org-known-external-and-deployer.json"],
    empty: ["fixtures/rules/V-008/empty/ec2-receipt-failed.json"],
  },
  evaluate(ctx) {
    const org = ctx.facts.ownership.orgSet();
    const states = blockStatesOf(ctx);
    const chains = createKeyChains(V008, ctx);
    const out = [
      ...ebsSnapshotShared(V008, ctx, org, states),
      ...amiShared(V008, ctx, org),
      ...rdsSnapshotShared(V008, ctx, org),
      ...blockPublicAccess(V008, ctx, states),
      ...rdsPublic(V008, ctx),
      ...shareEvents(V008, ctx, org),
      ...copyExportEvents(V008, ctx, chains),
      ...rdsPublicEvents(V008, ctx),
      ...chains,
      ...exposedThenReverted(V008, ctx),
    ];
    return gateChecks(V008, ctx, out);
  },
  fingerprint(f) {
    const check = String(f.facts.check);
    const keys = STATE_CHECKS.has(check)
      ? [`check:${check}`, `eid:${f.evidence[0]?.ref ?? ""}`]
      : check === "block_public_access"
        ? [`check:${check}`, `acct:${f.account}`]
        : [
            `check:${check}`,
            `p:${String(f.facts.principal_h ?? "")}`,
            `s:${String(f.facts.subject_h ?? f.facts.anchor_tid ?? (f.facts.account_level === true ? `acct:${f.account}` : ""))}`,
          ];
    if (check === "copy_export_event" && f.facts.operation) keys.push(`event:${String(f.facts.event)}`);
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
