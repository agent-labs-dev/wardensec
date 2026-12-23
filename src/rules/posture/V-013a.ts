import { z } from "zod";
import type {
  AccountId,
  Allowlists,
  Eid,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  RegionOrGlobal,
  Sev,
  SourceRef,
} from "../../model/index.js";
import { citedFieldsChanged, fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { weakImdsAllowance } from "../../policy/allowlists.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { type AnyVerifiedFact, isVerifiedTrue, unknown, verified, verifiedValue } from "../facts/index.js";
import { factKey } from "../facts/scope.js";
import type { Rule, RuleCtx } from "../types.js";

// V-013a IMDS posture slice (aws CP-01,-10; attck T1552.005).
const RULE_ID = "V-013a";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CP-01", "aws K8-10", "attck T1552.005"];
const ATTCK = ["T1552.005"];
export const HOP_LIMIT = 1;

// row, one named check per clause with the source it realises. `source: null` = a policy clause.
export const CHECKS = {
  DEFAULTS_HTTP_TOKENS: { source: "aws CP-01", clause: "GetInstanceMetadataDefaults HttpTokens != required" },
  DEFAULTS_HOP_LIMIT: { source: "aws CP-01", clause: "GetInstanceMetadataDefaults HttpPutResponseHopLimit != 1" },
  INSTANCE_HTTP_TOKENS: { source: "aws CP-01", clause: "instance MetadataOptions.HttpTokens != required" },
  INSTANCE_HOP_LIMIT: { source: "aws CP-01", clause: "instance MetadataOptions.HttpPutResponseHopLimit > 1" },
  NODE_IMDS_WEAK: {
    source: "aws K8-10",
    clause: "a weak instance joins an EKS node group by Auto Scaling group or launch template",
  },
  OUTSIDE_ALLOWLIST: { source: null, clause: "not covered by allowlists.weak_imds_asgs (boundary mark, max_count)" },
  SET_GROWTH: { source: "attck T1552.005", clause: "weak set larger than the baseline board's count" },
} as const satisfies Record<string, { source: SourceRef | null; clause: string }>;
export type CheckId = keyof typeof CHECKS;

export const TITLES = {
  defaults: "Account IMDS defaults do not require IMDSv2 with hop limit 1",
  instance_imdsv1: "EC2 instance accepts IMDSv1",
  instance_hop: "EC2 instance metadata hop limit above 1",
  instance_both: "EC2 instance accepts IMDSv1 with a hop limit above 1",
  node_imdsv1: "EKS node accepts IMDSv1",
  node_hop: "EKS node metadata hop limit above 1",
  node_both: "EKS node accepts IMDSv1 with a hop limit above 1",
  instance_unobserved: "EC2 instance IMDS posture unobserved: MetadataOptions absent",
  set: "Weak-IMDS instance set",
  set_grew: "Weak-IMDS instance set grew",
} as const;

// Static coverage phrases (Finding.coverage_note charset; joined with "; " under the 200-char cap).
export const NOTES = {
  allowlist_undecided: "weak-IMDS allowlist undecided: no instance carries the boundary tag mark",
  defaults_absent: "IMDS account defaults record absent for the region",
} as const;

// Contract with the normaliser (normalise/evidence.ts weakImdsMark): when allowlists.weak_imds_asgs is non-empty the
// boundary stamps, on every ec2.instance whose tags carry an entry's `asg_or_lt_tag`, that policy literal (first entry
// in policy order) at this material path.
export const ALLOWLIST_MARK = "WeakImdsAsgTag";

export const INSTANCE_FIELDS: readonly FieldPath[] = [
  "material.EnclaveOptions.Enabled",
  "material.MetadataOptions.HttpPutResponseHopLimit",
  "material.MetadataOptions.HttpTokens",
];
const DEFAULTS_FIELDS: readonly FieldPath[] = ["material.HttpPutResponseHopLimit", "material.HttpTokens"];

const HopLimit = z.number().int();
const InstanceMaterial = z.looseObject({
  State: z.looseObject({ Name: z.string().optional() }).optional(),
  MetadataOptions: z
    .looseObject({
      HttpTokens: z.enum(["optional", "required"]).optional(),
      HttpPutResponseHopLimit: HopLimit.optional(),
      HttpEndpoint: z.enum(["enabled", "disabled"]).optional(),
    })
    .optional(),
  AutoScalingGroupName_h: KeyedHashSchema.optional(),
  LaunchTemplate: z.looseObject({ LaunchTemplateId_h: KeyedHashSchema.optional() }).optional(),
  LaunchTime: z.string().optional(),
  EnclaveOptions: z.looseObject({ Enabled: z.boolean().optional() }).optional(),
  [ALLOWLIST_MARK]: z.string().optional(),
});
const DefaultsMaterial = z.looseObject({
  HttpTokens: z.enum(["optional", "required", "no-preference"]).optional(),
  HttpPutResponseHopLimit: HopLimit.optional(),
});
const NodegroupMaterial = z.looseObject({
  resources: z
    .looseObject({
      autoScalingGroups: z.array(z.looseObject({ name_h: KeyedHashSchema.optional() })).optional(),
    })
    .optional(),
  launchTemplate: z.looseObject({ id_h: KeyedHashSchema.optional() }).optional(),
});

// An instance the API lists but IMDS cannot serve: gone, or the endpoint is off.
const GONE_STATES: ReadonlySet<string> = new Set(["terminated", "shutting-down"]);

type Posture = "weak" | "hardened" | "unobserved" | "excluded";

export interface InstanceView {
  // AWS's EnclaveOptions.Enabled on the instance: a Nitro Enclave host.
  enclaveHost?: boolean;
  record: EvidenceRecord;
  posture: Posture;
  exclusion?: "terminated" | "endpoint_disabled";
  httpTokens?: "optional" | "required";
  hopLimit?: number;
  imdsv1: boolean;
  hopGt1: boolean;
  launchTime: string;
  ltHash?: KeyedHash;
  nodegroup?: EvidenceRecord;
  join?: NodegroupJoin;
  allowlistTag?: string;
}

interface Scope {
  account: AccountId;
  region: RegionOrGlobal;
  views: InstanceView[];
  defaults: EvidenceRecord[];
}

export function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function sourcesOf(checks: readonly CheckId[]): SourceRef[] {
  const out: SourceRef[] = [];
  for (const id of checks) {
    const s = CHECKS[id].source;
    if (s !== null && !out.includes(s)) out.push(s);
  }
  return out;
}

function setKey(account: AccountId, region: RegionOrGlobal): string {
  return `set:${account}:${region}`;
}

// The growth finding keys on the instances that grew the set (NEW or weakened since the baseline), or on the count when
// the diff names none (a board that lost the set, a first run outside BOOTSTRAP).
function growthKeys(account: AccountId, region: RegionOrGlobal, grown: readonly Eid[], count: number): string[] {
  return [setKey(account, region), "growth", ...(grown.length === 0 ? [`count:${count}`] : [...grown].sort())];
}

type NodegroupLookup = (record: EvidenceRecord) => EvidenceRecord | undefined;

// How an instance met the node groups: one group claims it, two or more do, a launching group no node group read here
// lists, or no launching group at all.
export type NodegroupJoin = "matched" | "ambiguous" | "group_unmatched" | "none";
export const GROUP_UNMATCHED_NOTE =
  "Launched by an Auto Scaling group no single EKS node group claims: fix its launch template, or a replacement returns.";
export const TEMPLATE_SHARED_NOTE =
  "Launch template is shared by two or more EKS node groups: fix the launch template, or a replacement returns.";

export function nodegroupJoinNote(record: EvidenceRecord, join: NodegroupJoin | undefined): string | undefined {
  if (join === "group_unmatched") return GROUP_UNMATCHED_NOTE;
  if (join === "ambiguous")
    return typeof record.material.AutoScalingGroupName_h === "string" ? GROUP_UNMATCHED_NOTE : TEMPLATE_SHARED_NOTE;
  return undefined;
}

export function nodegroupLookup(ctx: RuleCtx): NodegroupLookup {
  const join = nodegroupJoinOf(ctx);
  return (record) => join(record).nodegroup;
}

export function nodegroupJoinOf(ctx: RuleCtx): (record: EvidenceRecord) => {
  nodegroup?: EvidenceRecord;
  join: NodegroupJoin;
} {
  const matches = new Map<string, EvidenceRecord | null>();
  const key = (r: EvidenceRecord, by: string, h: string) =>
    factKey("eks.nodegroup", r.source.account, r.source.region, `${by}/${h}`);
  for (const ng of ctx.snapshot.byKind("eks.nodegroup")) {
    const m = NodegroupMaterial.safeParse(ng.material);
    if (!m.success) continue;
    const put = (by: string, hash: string) => {
      const k = key(ng, by, hash);
      matches.set(k, matches.has(k) ? null : ng);
    };
    if (m.data.launchTemplate?.id_h !== undefined) put("template", m.data.launchTemplate.id_h);
    for (const group of m.data.resources?.autoScalingGroups ?? []) {
      if (group.name_h !== undefined) put("group", group.name_h);
    }
  }
  const of = (match: EvidenceRecord | null | undefined, launched: boolean) =>
    match
      ? { nodegroup: match, join: "matched" as const }
      : { join: match === null ? ("ambiguous" as const) : launched ? ("group_unmatched" as const) : ("none" as const) };
  return (instance) => {
    const parsed = InstanceMaterial.safeParse(instance.material);
    if (!parsed.success) return { join: "none" };
    const { AutoScalingGroupName_h: group, LaunchTemplate: template } = parsed.data;
    // When AWS names the launching group, a shared launch template cannot override it.
    if (group !== undefined) return of(matches.get(key(instance, "group", group)), true);
    const hash = template?.LaunchTemplateId_h;
    return of(hash === undefined ? undefined : matches.get(key(instance, "template", hash)), false);
  };
}

export function viewOf(record: EvidenceRecord, nodegroupOf: NodegroupLookup): InstanceView {
  const parsed = InstanceMaterial.safeParse(record.material);
  const m = parsed.success ? parsed.data : InstanceMaterial.parse({});
  const view: InstanceView = {
    record,
    posture: "hardened",
    imdsv1: false,
    hopGt1: false,
    launchTime: m.LaunchTime ?? "",
  };
  const lt = m.LaunchTemplate?.LaunchTemplateId_h;
  if (lt !== undefined) view.ltHash = lt;
  const ng = nodegroupOf(record);
  if (ng !== undefined) view.nodegroup = ng;
  const mark = m[ALLOWLIST_MARK];
  if (mark !== undefined) view.allowlistTag = mark;
  const state = m.State?.Name;
  if (state !== undefined && GONE_STATES.has(state)) {
    view.posture = "excluded";
    view.exclusion = "terminated";
    return view;
  }
  const opts = m.MetadataOptions;
  if (opts?.HttpEndpoint === "disabled") {
    view.posture = "excluded";
    view.exclusion = "endpoint_disabled";
    return view;
  }
  // The API reports MetadataOptions for every instance it can; an item without HttpTokens is undecided, never clean.
  if (opts?.HttpTokens === undefined) {
    view.posture = "unobserved";
    return view;
  }
  view.httpTokens = opts.HttpTokens;
  if (opts.HttpPutResponseHopLimit !== undefined) view.hopLimit = opts.HttpPutResponseHopLimit;
  view.imdsv1 = opts.HttpTokens === "optional";
  view.hopGt1 = view.hopLimit !== undefined && view.hopLimit > HOP_LIMIT;
  view.enclaveHost = m.EnclaveOptions?.Enabled === true;
  view.posture = view.imdsv1 || view.hopGt1 ? "weak" : "hardened";
  return view;
}

// A mark that names a current policy entry; any other value on the path is no entry and covers nothing.
export function marked(
  v: InstanceView,
  allowlists: Allowlists,
  lookup: (tag: string) => number | undefined = (tag) => weakImdsAllowance(allowlists, tag),
): boolean {
  return v.allowlistTag !== undefined && lookup(v.allowlistTag) !== undefined;
}

// OUTSIDE_ALLOWLIST: per allowlisted tag, the `max_count` longest-running weak instances are covered; every later one
// is over the allowance and counts as outside — growth an allowance does not explain.
export function exemptSet(
  views: readonly InstanceView[],
  allowlists: Allowlists,
  lookup: (tag: string) => number | undefined = (tag) => weakImdsAllowance(allowlists, tag),
): Set<Eid> {
  const byTag = new Map<string, InstanceView[]>();
  for (const v of views) {
    if (v.posture !== "weak" || v.allowlistTag === undefined || !marked(v, allowlists, lookup)) continue;
    const list = byTag.get(v.allowlistTag);
    if (list === undefined) byTag.set(v.allowlistTag, [v]);
    else list.push(v);
  }
  const exempt = new Set<Eid>();
  for (const [tag, list] of byTag) {
    const allowance = lookup(tag) ?? 0;
    list.sort((a, b) =>
      a.launchTime < b.launchTime ? -1 : a.launchTime > b.launchTime ? 1 : byEid(a.record, b.record),
    );
    for (const v of list.slice(0, allowance)) exempt.add(v.record.eid);
  }
  return exempt;
}

function instanceTitle(v: InstanceView): string {
  const node = v.nodegroup !== undefined;
  if (v.imdsv1 && v.hopGt1) return node ? TITLES.node_both : TITLES.instance_both;
  if (v.imdsv1) return node ? TITLES.node_imdsv1 : TITLES.instance_imdsv1;
  return node ? TITLES.node_hop : TITLES.instance_hop;
}

// What a weak instance is worth. IMDSv1 is the SSRF-to-credentials path and HIGH wherever it is.
function instanceFloor(v: InstanceView): { floor: Sev; without_enclave?: Sev } {
  if (v.imdsv1 || v.nodegroup !== undefined || v.posture === "unobserved") return { floor: "high" };
  return v.enclaveHost ? { floor: "low", without_enclave: "medium" } : { floor: "medium" };
}

const SEV_ORDER: readonly Sev[] = ["info", "low", "medium", "high", "critical"];
function highest(floors: readonly Sev[]): Sev {
  return floors.reduce<Sev>((a, b) => (SEV_ORDER.indexOf(b) > SEV_ORDER.indexOf(a) ? b : a), "low");
}

function instanceChecks(v: InstanceView): CheckId[] {
  const out: CheckId[] = [];
  if (v.imdsv1) out.push("INSTANCE_HTTP_TOKENS");
  if (v.hopGt1) out.push("INSTANCE_HOP_LIMIT");
  if (v.nodegroup !== undefined) out.push("NODE_IMDS_WEAK");
  out.push("OUTSIDE_ALLOWLIST");
  return out;
}

interface Policy {
  entries: number;
  decidable: boolean;
}

function noteOf(parts: readonly string[]): { coverage_note: string } | Record<string, never> {
  return parts.length === 0 ? {} : { coverage_note: parts.join("; ") };
}

export function nodegroupJoinFields(record: EvidenceRecord): [FieldPath, FieldPath] {
  return typeof record.material.AutoScalingGroupName_h === "string"
    ? ["material.AutoScalingGroupName_h", "material.resources.autoScalingGroups[].name_h"]
    : ["material.LaunchTemplate.LaunchTemplateId_h", "material.launchTemplate.id_h"];
}

function instanceFinding(rule: Rule, ctx: RuleCtx, v: InstanceView, policy: Policy): Finding {
  const evidence: EvidenceCitation[] = [cite(v.record, [...INSTANCE_FIELDS])];
  const resources = [resourceOf(v.record)];
  if (v.nodegroup !== undefined) {
    const [instanceField, groupField] = nodegroupJoinFields(v.record);
    evidence[0] = cite(v.record, [...INSTANCE_FIELDS, instanceField]);
    evidence.push(cite(v.nodegroup, [groupField]));
    resources.push(resourceOf(v.nodegroup));
  }
  const unobserved = v.posture === "unobserved";
  const graded = instanceFloor(v);
  const facts: Facts = {
    subject: "instance",
    posture: v.posture,
    imdsv1: v.imdsv1,
    hop_limit_gt_1: v.hopGt1,
    eks_node: v.nodegroup !== undefined,
    ...(v.join === undefined ? {} : { nodegroup_join: v.join }),
    allowlist_entries: policy.entries,
    allowlist_decidable: policy.decidable,
    ...(v.httpTokens !== undefined ? { http_tokens: v.httpTokens } : {}),
    ...(v.hopLimit !== undefined ? { hop_limit: v.hopLimit } : {}),
    ...(v.enclaveHost ? { enclave_host: true } : {}),
    ...(graded.without_enclave !== undefined ? { floor_without_enclave: graded.without_enclave } : {}),
  };
  const checks: CheckId[] = unobserved ? ["INSTANCE_HTTP_TOKENS"] : instanceChecks(v);
  const joinNote = nodegroupJoinNote(v.record, v.join);
  const enclaveFact = verified("environment", "ec2_enclave_host", v.enclaveHost === true, {
    source: v.record.kind,
    kind: "evidence",
    observed_at: v.record.observed_at,
    refs: [v.record.eid],
  });
  const decision = ctx.facts.grade({
    ruleId: rule.id,
    base: graded.floor,
    ceiling: rule.band[1],
    band: rule.band,
    basis: [enclaveFact],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: [`instance:${v.record.eid}`],
    floor: decision.floor,
    ceiling: decision.ceiling,
    mode: "state",
    title: unobserved ? TITLES.instance_unobserved : instanceTitle(v),
    account: v.record.source.account,
    region: v.record.source.region,
    resources,
    evidence,
    facts,
    attack: { attck: [...ATTCK], sources: sourcesOf(checks) },
    exposure: decision.exposure,
    ...noteOf([
      ...(policy.decidable ? [] : [NOTES.allowlist_undecided]),
      ...(joinNote === undefined ? [] : [joinNote]),
    ]),
  });
  // A listed instance whose MetadataOptions the page did not carry: observed to exist, posture not observed (I9).
  return unobserved ? { ...f, state: "UNOBSERVED" } : f;
}

// The account-level default is one setting per region, and an estate reads seventeen of them per account: one finding
// each was thirty HIGH rows saying the same sentence, most about regions with nothing in them.
const DEFAULTS_CITED_MAX = 25;

interface WeakDefault {
  record: EvidenceRecord;
  tokensRequired: boolean;
  tokensOptional: boolean;
  hopOne: boolean;
  instances: number;
  complete: boolean;
}

function weakDefault(record: EvidenceRecord, instances: number, complete: boolean): WeakDefault | null {
  const parsed = DefaultsMaterial.safeParse(record.material);
  const m = parsed.success ? parsed.data : DefaultsMaterial.parse({});
  const tokensRequired = m.HttpTokens === "required";
  const hopOne = m.HttpPutResponseHopLimit === HOP_LIMIT;
  return tokensRequired && hopOne
    ? null
    : { record, tokensRequired, tokensOptional: m.HttpTokens === "optional", hopOne, instances, complete };
}

function defaultsFinding(
  rule: Rule,
  ctx: RuleCtx,
  account: AccountId,
  weak: readonly WeakDefault[],
  regionsRead: number,
  basis: readonly AnyVerifiedFact[],
): Finding | null {
  if (weak.length === 0) return null;
  const sorted = [...weak].sort((a, b) => byEid(a.record, b.record));
  const cited = sorted.slice(0, DEFAULTS_CITED_MAX);
  const tokens = sorted.filter((w) => !w.tokensRequired).length;
  const hops = sorted.filter((w) => !w.hopOne).length;
  const complete = sorted.every((w) => w.complete || w.instances > 0);
  const populated = sorted.filter((w) => w.instances > 0).length;
  const checks: CheckId[] = [];
  if (tokens > 0) checks.push("DEFAULTS_HTTP_TOKENS");
  if (hops > 0) checks.push("DEFAULTS_HOP_LIMIT");
  const facts: Facts = {
    subject: "defaults",
    regions_read: regionsRead,
    regions_weak: sorted.length,
    [complete ? "regions_weak_with_instances" : "regions_weak_with_instances_at_least"]: populated,
    regions_tokens_not_required: tokens,
    regions_hop_limit_not_one: hops,
    ...(sorted.length > cited.length ? { evidence_joined: sorted.length, evidence_truncated: true } : {}),
  };
  const emptyGrade = weak.some((w) => w.tokensOptional) ? "medium" : "low";
  const livePositive = basis.find(
    (b) => b.fact === "live_instance_count" && b.status === "verified" && typeof b.value === "number" && b.value > 0,
  );
  const liveAny = basis.find((b) => b.fact === "live_instance_count");
  const populatedProv = (populated > 0 ? livePositive?.provenance : liveAny?.provenance) ?? {
    source: RULE_ID,
    kind: "derived" as const,
    observed_at: cited[0]?.record.observed_at ?? ctx.clock.now,
  };
  const populatedFact =
    populated > 0 || complete
      ? verified("environment", "weak_imds_regions_with_instances", populated > 0, populatedProv)
      : unknown("environment", "weak_imds_regions_with_instances", "receipt_incomplete", populatedProv);
  const decision = ctx.facts.grade({
    ruleId: rule.id,
    base: complete ? emptyGrade : "high",
    ceiling: rule.band[1],
    band: rule.band,
    escalate: [{ when: populatedFact, to: "high" }],
    basis,
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [`defaults:${account}`],
    mode: "state",
    title: TITLES.defaults,
    account,
    floor: decision.floor,
    ceiling: decision.ceiling,
    resources: cited.map((w) => resourceOf(w.record)),
    evidence: cited.map((w) => cite(w.record, [...DEFAULTS_FIELDS])),
    facts,
    attack: { attck: [...ATTCK], sources: sourcesOf(checks) },
    exposure: decision.exposure,
    ...(!complete ? { coverage_note: "EC2 inventory was incomplete in regions with weak defaults." } : {}),
  });
}

function baselineCount(ctx: RuleCtx, fingerprint: string): number | undefined {
  const before = ctx.history.baseline.find((b) => b.fingerprint === fingerprint && b.state !== "RESOLVED");
  const n = before?.facts.weak_instances;
  if (typeof n === "number") return n;
  // No board entry outside BOOTSTRAP: the previous run saw no weak set here.
  return isVerifiedTrue(ctx.facts.environment.isBootstrap()) ? undefined : 0;
}

export function changedOn(ctx: RuleCtx, eid: Eid): boolean {
  const c = ctx.diff.byEid(eid);
  return (
    c?.kind === "CHANGED" &&
    c.reason === undefined &&
    citedFieldsChanged(
      c.changed_paths.map((p) => p.path),
      INSTANCE_FIELDS,
    )
  );
}

interface SetView {
  live: InstanceView[];
  weak: InstanceView[];
  outside: InstanceView[];
  before: number | undefined;
  grew: boolean;
  newWeak: InstanceView[];
  weakened: InstanceView[];
}

function setView(ctx: RuleCtx, scope: Scope, exempt: ReadonlySet<Eid>): SetView {
  const live = scope.views.filter((v) => v.exclusion !== "terminated");
  const weak = live.filter((v) => v.posture === "weak");
  const outside = weak.filter((v) => !exempt.has(v.record.eid)).sort((a, b) => byEid(a.record, b.record));
  const fingerprint = fingerprintFor(RULE_ID, ruleMajor(VERSION), [setKey(scope.account, scope.region)]);
  const before = baselineCount(ctx, fingerprint);
  return {
    live,
    weak,
    outside,
    before,
    grew: before !== undefined && outside.length > before,
    newWeak: outside.filter((v) => ctx.diff.byEid(v.record.eid)?.kind === "NEW"),
    weakened: outside.filter((v) => changedOn(ctx, v.record.eid)),
  };
}

function setFinding(rule: Rule, ctx: RuleCtx, scope: Scope, view: SetView, policy: Policy): Finding | null {
  const { live, weak, outside, before, grew } = view;
  if (outside.length === 0) return null;
  const facts: Facts = {
    subject: "set",
    instances: live.length,
    weak_instances: outside.length,
    imdsv1_instances: outside.filter((v) => v.imdsv1).length,
    hop_limit_gt_1_instances: outside.filter((v) => v.hopGt1).length,
    eks_nodes: outside.filter((v) => v.nodegroup !== undefined).length,
    enclave_hosts: outside.filter((v) => v.enclaveHost).length,
    launch_templates: new Set(outside.map((v) => v.ltHash).filter((h) => h !== undefined)).size,
    allowlist_entries: policy.entries,
    allowlist_decidable: policy.decidable,
    allowlisted_instances: weak.length - outside.length,
    over_allowance_instances: outside.filter((v) =>
      marked(v, ctx.policy.allowlists, (tag) => verifiedValue(ctx.facts.ownership.weakImdsAllowance(tag))),
    ).length,
    undecided_instances: live.filter((v) => v.posture === "unobserved").length,
    endpoint_disabled_instances: live.filter((v) => v.exclusion === "endpoint_disabled").length,
    new_weak_instances: view.newWeak.length,
    weakened_instances: view.weakened.length,
    grew,
    ...(before !== undefined ? { baseline_weak_instances: before } : {}),
    ...(before !== undefined && grew ? { growth: outside.length - before } : {}),
  };
  const checks: CheckId[] = ["INSTANCE_HTTP_TOKENS", "INSTANCE_HOP_LIMIT", "OUTSIDE_ALLOWLIST"];
  if (facts.eks_nodes !== 0) checks.push("NODE_IMDS_WEAK");
  const notes: string[] = [];
  if (!policy.decidable) notes.push(NOTES.allowlist_undecided);
  if (scope.defaults.length === 0) notes.push(NOTES.defaults_absent);
  const decision = ctx.facts.grade({
    ruleId: rule.id,
    // The set is worth what its worst member is worth.
    base: highest(outside.map((v) => instanceFloor(v).floor)),
    ceiling: rule.band[1],
    band: rule.band,
    basis: [ctx.facts.environment.isBootstrap()],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [setKey(scope.account, scope.region)],
    floor: decision.floor,
    ceiling: decision.ceiling,
    mode: "state",
    title: TITLES.set,
    account: scope.account,
    region: scope.region,
    resources: outside.map((v) => resourceOf(v.record)),
    evidence: outside.map((v) => cite(v.record, [...INSTANCE_FIELDS])),
    facts,
    attack: { attck: [...ATTCK], sources: sourcesOf(checks) },
    exposure: decision.exposure,
    ...noteOf(notes),
  });
}

// SET_GROWTH: its own diff finding, keyed on the instances that grew the set, so the growth is a NEW item and a later
// shrink resolves it while the set finding stands.
function growthFinding(rule: Rule, ctx: RuleCtx, scope: Scope, view: SetView, policy: Policy): Finding | null {
  const { outside, before } = view;
  if (!view.grew || before === undefined) return null;
  const grownEids = new Set([...view.newWeak, ...view.weakened].map((v) => v.record.eid));
  const grown = outside.filter((v) => grownEids.has(v.record.eid));
  const cited = grown.length === 0 ? outside : grown;
  const facts: Facts = {
    subject: "growth",
    weak_instances: outside.length,
    baseline_weak_instances: before,
    growth: outside.length - before,
    new_weak_instances: view.newWeak.length,
    weakened_instances: view.weakened.length,
    grown: grown.length,
    allowlist_entries: policy.entries,
    allowlist_decidable: policy.decidable,
  };
  const decision = ctx.facts.grade({
    ruleId: rule.id,
    base: "high",
    ceiling: rule.band[1],
    band: rule.band,
    basis: [ctx.facts.environment.isBootstrap()],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: growthKeys(
      scope.account,
      scope.region,
      grown.map((v) => v.record.eid),
      outside.length,
    ),
    floor: decision.floor,
    ceiling: decision.ceiling,
    mode: "diff",
    title: TITLES.set_grew,
    account: scope.account,
    region: scope.region,
    resources: cited.map((v) => resourceOf(v.record)),
    evidence: cited.map((v) => cite(v.record, [...INSTANCE_FIELDS])),
    facts,
    attack: { attck: [...ATTCK], sources: sourcesOf(["SET_GROWTH", "INSTANCE_HTTP_TOKENS", "INSTANCE_HOP_LIMIT"]) },
    exposure: decision.exposure,
    ...noteOf(policy.decidable ? [] : [NOTES.allowlist_undecided]),
  });
}

function scopesOf(ctx: RuleCtx): Scope[] {
  const scopes = new Map<string, Scope>();
  const at = (r: EvidenceRecord): Scope => {
    const key = factKey("ec2.imds_defaults", r.source.account, r.source.region, "");
    let s = scopes.get(key);
    if (s === undefined) {
      s = { account: r.source.account, region: r.source.region, views: [], defaults: [] };
      scopes.set(key, s);
    }
    return s;
  };
  const join = nodegroupJoinOf(ctx);
  for (const r of [...ctx.snapshot.byKind("ec2.instance")].sort(byEid)) {
    const hit = join(r);
    at(r).views.push({ ...viewOf(r, () => hit.nodegroup), join: hit.join });
  }
  for (const r of [...ctx.snapshot.byKind("ec2.imds_defaults")].sort(byEid)) at(r).defaults.push(r);
  return [...scopes.values()];
}

export const V013A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Instance metadata defaults",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["ec2.instance", "ec2.imds_defaults", "eks.nodegroup"],
  // A weak set that grew is a condition of the fleet (autoscaling adds instances), not anyone's act.
  conditions: ["growth"],
  remediation: "R-12",
  fixtures: {
    positive: [
      "fixtures/rules/V-013a/pos/defaults-and-instances.json",
      "fixtures/rules/V-013a/pos/set-grew-over-baseline.json",
      "fixtures/rules/V-013a/pos/allowance-exceeded.json",
    ],
    negative: ["fixtures/rules/V-013a/neg/hardened-estate.json"],
    empty: ["fixtures/rules/V-013a/empty/ec2-receipt-failed.json"],
  },
  evaluate(ctx) {
    const scopes = scopesOf(ctx);
    const allowlists = ctx.policy.allowlists;
    const entries = allowlists.weak_imds_asgs.length;
    const lookupAllowance = (tag: string) => verifiedValue(ctx.facts.ownership.weakImdsAllowance(tag));
    // The exemption clause is decidable when there is nothing to exempt, or the boundary demonstrably stamps the mark.
    const policy: Policy = {
      entries,
      decidable: entries === 0 || scopes.some((s) => s.views.some((v) => marked(v, allowlists, lookupAllowance))),
    };
    const out: Finding[] = [];
    const byAccount = new Map<AccountId, { weak: WeakDefault[]; read: number; basis: AnyVerifiedFact[] }>();
    for (const scope of scopes) {
      const acct = byAccount.get(scope.account) ?? { weak: [], read: 0, basis: [] };
      byAccount.set(scope.account, acct);
      for (const d of scope.defaults) {
        // A region whose ec2 read left no usable receipt was computed from nothing (I9): it is neither read nor weak
        // here, and one such region must not cost the account its whole finding.
        const statusFact = ctx.facts.environment.scopeNeedStatus("ec2.imds_defaults", {
          account: scope.account,
          region: scope.region,
        });
        const status = verifiedValue(statusFact);
        if (status !== "OK" && status !== "PARTIAL" && status !== "SUSPECT_ZERO") continue;
        acct.read += 1;
        acct.basis.push(statusFact);
        // Live machines only, as the set finding counts them: a terminated instance launches nothing.
        const liveFact =
          scope.region === "global" ? undefined : ctx.facts.environment.liveInstanceCount(scope.account, scope.region);
        if (liveFact !== undefined) acct.basis.push(liveFact);
        const w = weakDefault(d, liveFact?.atLeast ?? 0, liveFact?.complete ?? false);
        if (w !== null) acct.weak.push(w);
      }
    }
    for (const [account, d] of [...byAccount].sort(([a], [b]) => a.localeCompare(b))) {
      const f = defaultsFinding(V013A, ctx, account, d.weak, d.read, d.basis);
      if (f !== null) out.push(f);
    }
    for (const scope of scopes) {
      const exempt = exemptSet(scope.views, allowlists, lookupAllowance);
      for (const v of scope.views) {
        if (v.posture === "unobserved" || (v.posture === "weak" && !exempt.has(v.record.eid)))
          out.push(instanceFinding(V013A, ctx, v, policy));
      }
      const view = setView(ctx, scope, exempt);
      const set = setFinding(V013A, ctx, scope, view, policy);
      if (set !== null) out.push(set);
      const growth = growthFinding(V013A, ctx, scope, view, policy);
      if (growth !== null) out.push(growth);
    }
    return out;
  },
  fingerprint(f) {
    const major = ruleMajor(VERSION);
    const region = f.region ?? "global";
    if (f.facts.subject === "set") return fingerprintFor(RULE_ID, major, [setKey(f.account, region)]);
    if (f.facts.subject === "growth") {
      const grown = f.facts.grown === 0 ? [] : f.evidence.map((c) => c.ref);
      return fingerprintFor(RULE_ID, major, growthKeys(f.account, region, grown, Number(f.facts.weak_instances)));
    }
    // The defaults finding is the account's: its membership moves with the regions read, its identity does not.
    if (f.facts.subject === "defaults") return fingerprintFor(RULE_ID, major, [`defaults:${f.account}`]);
    const ref = f.evidence[0]?.ref ?? "";
    return fingerprintFor(RULE_ID, major, [`instance:${ref}`]);
  },
};
