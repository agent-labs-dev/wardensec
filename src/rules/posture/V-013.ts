import { z } from "zod";
import type {
  AccountId,
  Eid,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  RegionOrGlobal,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { verified, verifiedValue } from "../facts/index.js";
import type { Rule, RuleCtx } from "../types.js";
import {
  byEid,
  changedOn,
  exemptSet,
  INSTANCE_FIELDS,
  type InstanceView,
  marked,
  NOTES,
  nodegroupLookup,
  viewOf,
} from "./V-013a.js";

// V-013 IMDS posture, the full rule. It adds to the V-013a slice, which keeps every per-instance,
// account-defaults and region-set finding; V-013 says only what the slice cannot: what a launch template launches, and
// when the fleet launched from it grows.
const RULE_ID = "V-013";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CP-01", "aws K8-10"];

export const CHECKS = {
  TEMPLATE_IMDSV1: {
    source: "aws CP-01",
    clause: "every live instance of the template's newest version accepts IMDSv1",
  },
  TEMPLATE_NODE_HOP_LIMIT: {
    source: "aws K8-10",
    clause: "every live node of a nodegroup template's newest version has a hop limit above 1",
  },
  OUTSIDE_ALLOWLIST: { source: null, clause: "not covered by allowlists.weak_imds_asgs (boundary mark, max_count)" },
  TEMPLATE_FLEET_GROWTH: { source: "aws CP-01", clause: "the template's weak fleet is larger than the board's count" },
} as const satisfies Record<string, { source: SourceRef | null; clause: string }>;
export type CheckId = keyof typeof CHECKS;

export const TITLES = {
  imdsv1: "Launch template launches instances that accept IMDSv1",
  node_hop: "EKS node launch template launches nodes with a metadata hop limit above 1",
  grew: "Weak-IMDS launch template fleet grew",
} as const;

// The slice's instance paths plus the join: which template, and which of its versions, the instance launched from.
export const TEMPLATE_FIELDS: readonly FieldPath[] = [
  ...INSTANCE_FIELDS,
  "material.LaunchTemplate.LaunchTemplateId_h",
  "material.LaunchTemplate.Version",
].sort();
const NODEGROUP_FIELDS: readonly FieldPath[] = ["material.launchTemplate.id_h"];
const CITED_MAX = 25;

interface Member {
  view: InstanceView;
  version: string;
}

interface Template {
  account: AccountId;
  region: RegionOrGlobal;
  lt: KeyedHash;
  members: Member[];
  nodegroup?: EvidenceRecord;
}

interface Policy {
  entries: number;
  decidable: boolean;
}

function versionOf(r: EvidenceRecord): string {
  const lt = (r.material as { LaunchTemplate?: { Version?: unknown } }).LaunchTemplate;
  return typeof lt?.Version === "string" ? lt.Version : "";
}

function templateKey(account: AccountId, region: RegionOrGlobal, lt: KeyedHash): string {
  return `lt:${account}:${region}:${lt}`;
}

function growthKeys(base: string, grown: readonly Eid[], count: number): string[] {
  return [base, "growth", ...(grown.length === 0 ? [`count:${count}`] : [...grown].sort())];
}

function sourcesOf(checks: readonly CheckId[]): SourceRef[] {
  const out: SourceRef[] = [];
  for (const id of checks) {
    const s = CHECKS[id].source;
    if (s !== null && !out.includes(s)) out.push(s);
  }
  return out;
}

// Live, reachable instances launched from a template, grouped per account × region × template hash.
function templatesOf(views: readonly InstanceView[]): Template[] {
  const out = new Map<string, Template>();
  for (const view of views) {
    if (view.ltHash === undefined || view.posture === "excluded") continue;
    const { account, region } = view.record.source;
    const key = templateKey(account, region, view.ltHash);
    let t = out.get(key);
    if (t === undefined) {
      t = { account, region, lt: view.ltHash, members: [] };
      out.set(key, t);
    }
    t.members.push({ view, version: versionOf(view.record) });
    if (t.nodegroup === undefined && view.nodegroup !== undefined) t.nodegroup = view.nodegroup;
  }
  return [...out.values()];
}

// The members launched from the version of the newest launch (launch time, then eid, decides).
function cohortOf(t: Template): Member[] {
  const newest = [...t.members].sort((a, b) =>
    a.view.launchTime > b.view.launchTime
      ? -1
      : a.view.launchTime < b.view.launchTime
        ? 1
        : byEid(a.view.record, b.view.record),
  )[0];
  return newest === undefined ? [] : t.members.filter((m) => m.version === newest.version);
}

type WeakClass = "imdsv1" | "node_hop";

function classOf(t: Template, cohort: readonly Member[]): WeakClass | null {
  if (cohort.length === 0 || !cohort.every((m) => m.view.posture === "weak")) return null;
  if (cohort.every((m) => m.view.imdsv1)) return "imdsv1";
  if (t.nodegroup !== undefined && cohort.every((m) => m.view.hopGt1)) return "node_hop";
  return null;
}

function baselineCount(ctx: RuleCtx, base: string): number | undefined {
  const fp = fingerprintFor(RULE_ID, ruleMajor(VERSION), [base]);
  const before = ctx.history.baseline.find((b) => b.fingerprint === fp && b.state !== "RESOLVED");
  const n = before?.facts.weak_instances;
  return typeof n === "number" ? n : undefined;
}

function citations(records: readonly EvidenceRecord[], nodegroup: EvidenceRecord | undefined) {
  const cited = [...records].sort(byEid).slice(0, CITED_MAX);
  const evidence = cited.map((r) => cite(r, [...TEMPLATE_FIELDS]));
  const resources = cited.map((r) => resourceOf(r));
  if (nodegroup !== undefined) {
    evidence.push(cite(nodegroup, [...NODEGROUP_FIELDS]));
    resources.push(resourceOf(nodegroup));
  }
  const truncated: Facts =
    records.length > cited.length ? { evidence_joined: records.length, evidence_truncated: true } : {};
  return { evidence, resources, truncated, cited };
}

function noteOf(policy: Policy): { coverage_note: string } | Record<string, never> {
  return policy.decidable ? {} : { coverage_note: NOTES.allowlist_undecided };
}

// IMDSv2 required and a hop limit of exactly two: what a managed node group sets by default.
function hopTwoNode(view: InstanceView): boolean {
  return view.httpTokens === "required" && view.hopLimit === 2;
}

const PublicInterfaces = z.looseObject({
  NetworkInterfaces: z
    .array(z.looseObject({ Association: z.looseObject({ PublicIp_h: z.string().optional() }).optional() }))
    .optional(),
});

// An address of its own on the internet, on any interface: then a proxy or a request it can be made to send matters
// more. Interfaces that do not parse prove no absence.
function publiclyAddressed(record: EvidenceRecord): boolean {
  if (record.material.PublicIpAddress_h !== undefined || record.material.has_public_ipv6 === true) return true;
  const v = PublicInterfaces.safeParse(record.volatile);
  return !v.success || (v.data.NetworkInterfaces ?? []).some((i) => i.Association?.PublicIp_h !== undefined);
}

function evaluateTemplate(ctx: RuleCtx, t: Template, exempt: ReadonlySet<Eid>, policy: Policy): Finding[] {
  const cohort = cohortOf(t);
  const cls = classOf(t, cohort);
  if (cls === null || cohort.every((m) => exempt.has(m.view.record.eid))) return [];
  const weak = t.members.filter((m) => m.view.posture === "weak");
  const outside = weak.filter((m) => !exempt.has(m.view.record.eid));
  const base = templateKey(t.account, t.region, t.lt);
  const before = baselineCount(ctx, base);
  const grew = before !== undefined && outside.length > before;
  const eksNode = t.nodegroup !== undefined;
  const classChecks: CheckId[] = cls === "imdsv1" ? ["TEMPLATE_IMDSV1"] : ["TEMPLATE_NODE_HOP_LIMIT"];
  if (cls === "imdsv1" && eksNode) classChecks.push("TEMPLATE_NODE_HOP_LIMIT");
  const common: Facts = {
    launch_template_h: t.lt,
    eks_node: eksNode,
    allowlist_entries: policy.entries,
    allowlist_decidable: policy.decidable,
  };
  const state = citations(
    cohort.map((m) => m.view.record),
    t.nodegroup,
  );
  const hopTwoOnly = cls === "node_hop" && cohort.every(({ view }) => hopTwoNode(view));
  const hopTwoFact = verified("environment", "node_hop_two_only", hopTwoOnly, {
    source: "ec2.instance",
    kind: "evidence",
    observed_at: state.cited[0]?.observed_at ?? ctx.clock.now,
    refs: state.cited.map((r) => r.eid),
  });
  const grade = hopTwoOnly ? "medium" : "high";
  const stateGraded = ctx.facts.grade({
    ruleId: V013.id,
    base: grade,
    ceiling: grade,
    band: V013.band,
    basis: [hopTwoFact],
  });
  const out: Finding[] = [
    makeFinding(V013, ctx.clock, {
      conditionKeys: [base],
      floor: stateGraded.floor,
      ceiling: stateGraded.ceiling,
      mode: "state",
      title: TITLES[cls],
      account: t.account,
      region: t.region,
      resources: state.resources,
      evidence: state.evidence,
      facts: {
        subject: "launch_template",
        ...common,
        imdsv1: cohort.every((m) => m.view.imdsv1),
        hop_limit_gt_1: cohort.every((m) => m.view.hopGt1),
        template_instances: t.members.length,
        cohort_instances: cohort.length,
        weak_instances: outside.length,
        allowlisted_instances: weak.length - outside.length,
        grew,
        ...(before !== undefined ? { baseline_weak_instances: before } : {}),
        ...state.truncated,
      },
      attack: { attck: [], sources: sourcesOf([...classChecks, "OUTSIDE_ALLOWLIST"]) },
      exposure: stateGraded.exposure,
      ...noteOf(policy),
    }),
  ];
  if (!grew || before === undefined) return out;
  const newWeak = outside.filter((m) => ctx.diff.byEid(m.view.record.eid)?.kind === "NEW");
  const weakened = outside.filter((m) => changedOn(ctx, m.view.record.eid));
  const grownIds = new Set([...newWeak, ...weakened].map((m) => m.view.record.eid));
  const grown = outside.filter((m) => grownIds.has(m.view.record.eid)).map((m) => m.view.record);
  const growth = citations(grown.length === 0 ? outside.map((m) => m.view.record) : grown, undefined);
  // A grown set larger than the citation cap is keyed on the count, as the fingerprint can only see what is cited.
  const keyed = grown.length > 0 && grown.length <= CITED_MAX ? grown.map((r) => r.eid) : [];
  // Growth is no worse than what grew: a node on the required token with the managed node group's own hop limit of two
  // is graded as its template is. One old-protocol, higher-hop, undecided or publicly addressed instance is High.
  // Where the instances seen to join or weaken explain only part of the growth, all are judged.
  const added =
    grown.length < outside.length - before ? outside : outside.filter((m) => grownIds.has(m.view.record.eid));
  const plainNodes = eksNode && added.every(({ view }) => hopTwoNode(view) && !publiclyAddressed(view.record));
  const growthGrade = plainNodes ? "medium" : "high";
  const growthGraded = ctx.facts.grade({
    ruleId: V013.id,
    base: growthGrade,
    ceiling: growthGrade,
    band: V013.band,
    basis: [
      hopTwoFact,
      verified("use", "weak_imds_template_grew", true, {
        source: "ec2.instance",
        kind: "evidence",
        observed_at: growth.cited[0]?.observed_at ?? ctx.clock.now,
        refs: growth.cited.map((r) => r.eid),
      }),
    ],
  });
  out.push(
    makeFinding(V013, ctx.clock, {
      conditionKeys: growthKeys(base, keyed, outside.length),
      floor: growthGraded.floor,
      ceiling: growthGraded.ceiling,
      mode: "diff",
      title: TITLES.grew,
      account: t.account,
      region: t.region,
      resources: growth.resources,
      evidence: growth.evidence,
      facts: {
        subject: "growth",
        ...common,
        weak_instances: outside.length,
        baseline_weak_instances: before,
        growth: outside.length - before,
        new_weak_instances: newWeak.length,
        weakened_instances: weakened.length,
        grown: grown.length,
        ...growth.truncated,
      },
      attack: { attck: [], sources: sourcesOf(["TEMPLATE_FLEET_GROWTH", ...classChecks]) },
      exposure: growthGraded.exposure,
      ...noteOf(policy),
    }),
  );
  return out;
}

export const V013: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "IMDS posture",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: ["ec2.instance", "eks.nodegroup"],
  // A weak set that grew is a condition of the fleet (autoscaling adds instances), not anyone's act.
  conditions: ["growth"],
  remediation: "R-12",
  fixtures: {
    positive: [
      "fixtures/rules/V-013/pos/weak-launch-templates.json",
      "fixtures/rules/V-013/pos/template-fleet-grew.json",
    ],
    negative: ["fixtures/rules/V-013/neg/hardened-templates.json"],
    empty: ["fixtures/rules/V-013/empty/ec2-receipt-failed.json"],
  },
  evaluate(ctx) {
    const nodegroups = nodegroupLookup(ctx);
    const views = [...ctx.snapshot.byKind("ec2.instance")].sort(byEid).map((r) => viewOf(r, nodegroups));
    const allowlists = ctx.policy.allowlists;
    const entries = allowlists.weak_imds_asgs.length;
    const lookupAllowance = (tag: string) => verifiedValue(ctx.facts.ownership.weakImdsAllowance(tag));
    const policy: Policy = {
      entries,
      decidable: entries === 0 || views.some((v) => marked(v, allowlists, lookupAllowance)),
    };
    // The allowance is per tag across the region, as the slice counts it: the same instances are covered.
    const byScope = new Map<string, InstanceView[]>();
    for (const v of views) {
      const key = `${v.record.source.account}/${v.record.source.region}`;
      byScope.set(key, [...(byScope.get(key) ?? []), v]);
    }
    const exempt = new Map([...byScope].map(([k, vs]) => [k, exemptSet(vs, allowlists, lookupAllowance)] as const));
    return templatesOf(views).flatMap((t) =>
      evaluateTemplate(ctx, t, exempt.get(`${t.account}/${t.region}`) ?? new Set<Eid>(), policy),
    );
  },
  fingerprint(f) {
    const major = ruleMajor(VERSION);
    const base = templateKey(f.account, f.region ?? "global", String(f.facts.launch_template_h));
    if (f.facts.subject !== "growth") return fingerprintFor(RULE_ID, major, [base]);
    const keyed = f.facts.grown === 0 || f.facts.evidence_truncated === true ? [] : f.evidence.map((c) => c.ref);
    return fingerprintFor(RULE_ID, major, growthKeys(base, keyed, Number(f.facts.weak_instances)));
  },
};
