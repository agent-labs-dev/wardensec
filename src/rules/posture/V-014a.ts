import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import type { Rule, RuleCtx } from "../types.js";

// V-014a EKS public endpoint slice (aws NW-03; the phase-1 slice of V-014).
const RULE_ID = "V-014a";
const VERSION = "1.0";
const SOURCES = ["aws NW-03"] as const;
const COLLECTOR = "eks";
const SOURCE_API = "eks:DescribeCluster";

// Each predicate clause and the field the collector answers it from.
export const CHECKS = {
  endpoint_public_access: "material.resourcesVpcConfig.endpointPublicAccess",
  public_access_cidrs_any: "material.resourcesVpcConfig.publicAccessCidrs",
  public_access_cidrs_wide: "material.resourcesVpcConfig.publicAccessCidrs_v4prefixlen",
} as const satisfies Record<string, FieldPath>;
export type CheckId = keyof typeof CHECKS;
const V6_PREFIX_FIELD: FieldPath = "material.resourcesVpcConfig.publicAccessCidrs_v6prefixlen";

const ANY_IPV4 = "0.0.0.0/0";
const ANY_IPV6 = "::/0";
// The internet in pieces: a hashed list covering at least half the IPv4 space, any prefix this short or shorter.
const WIDE_V4_SHARE = 0.5;
const WIDE_PREFIX = 8;

export const TITLES = {
  open: "EKS API endpoint public to any address",
  wide: "EKS API endpoint public to most of the internet",
  undecidable: "EKS API endpoint exposure undecidable from evidence",
} as const;

const VpcConfig = z.looseObject({
  endpointPublicAccess: z.boolean().optional(),
  endpointPrivateAccess: z.boolean().optional(),
  publicAccessCidrs: z.array(z.string()).default([]),
  publicAccessCidrs_h: z.array(KeyedHashSchema).default([]),
  publicAccessCidrs_v4prefixlen: z.array(z.number().int().min(0).max(32)).default([]),
  publicAccessCidrs_v6prefixlen: z.array(z.number().int().min(0).max(128)).default([]),
});
const ClusterMaterial = z.looseObject({ resourcesVpcConfig: VpcConfig.optional() });

type Verdict = { kind: "clean" } | { kind: "open"; facts: Facts } | { kind: "undecidable"; check: CheckId };

function verdictOf(record: EvidenceRecord): Verdict {
  const parsed = ClusterMaterial.safeParse(record.material);
  const vpc = parsed.success ? parsed.data.resourcesVpcConfig : undefined;
  // endpoint_public_access: eks:DescribeCluster resourcesVpcConfig.endpointPublicAccess.
  if (vpc?.endpointPublicAccess === undefined) return { kind: "undecidable", check: "endpoint_public_access" };
  if (!vpc.endpointPublicAccess) return { kind: "clean" };
  // public_access_cidrs_any: eks:DescribeCluster resourcesVpcConfig.publicAccessCidrs holds 0.0.0.0/0 or ::/0.
  const anyV4 = vpc.publicAccessCidrs.includes(ANY_IPV4);
  const anyV6 = vpc.publicAccessCidrs.includes(ANY_IPV6);
  const restricted =
    vpc.publicAccessCidrs_h.length + vpc.publicAccessCidrs.filter((c) => c !== ANY_IPV4 && c !== ANY_IPV6).length;
  const total = restricted + (anyV4 ? 1 : 0) + (anyV6 ? 1 : 0);
  // public_access_cidrs_wide: the address space the list covers, from prefix lengths alone (0.0.0.0/0 counts as the
  // whole of it); two /1s are the internet without the literal.
  const v4 = vpc.publicAccessCidrs_v4prefixlen;
  const v6 = vpc.publicAccessCidrs_v6prefixlen;
  const v4Share = Math.min(1, v4.reduce((sum, p) => sum + 2 ** (32 - p), 0) / 2 ** 32);
  const minV4 = v4.length === 0 ? -1 : Math.min(...v4);
  const minV6 = v6.length === 0 ? -1 : Math.min(...v6);
  const wide =
    !anyV4 &&
    !anyV6 &&
    (v4Share >= WIDE_V4_SHARE || (minV4 >= 0 && minV4 <= WIDE_PREFIX) || (minV6 >= 0 && minV6 <= WIDE_PREFIX));
  if (!anyV4 && !anyV6 && !wide) {
    // EKS keeps at least one CIDR while the public endpoint is on: no CIDR at all means the page carried no list.
    return total === 0 ? { kind: "undecidable", check: "public_access_cidrs_any" } : { kind: "clean" };
  }
  const facts: Facts = {
    decidable: true,
    endpoint_public_access: true,
    public_access_cidrs_any: anyV4 || anyV6,
    public_access_cidrs_wide: wide,
    any_ipv4: anyV4,
    any_ipv6: anyV6,
    public_access_cidrs: total,
    restricted_cidrs: restricted,
    ipv4_share: Math.round(v4Share * 1000) / 1000,
    min_v4_prefix: minV4,
    min_v6_prefix: minV6,
  };
  if (vpc.endpointPrivateAccess !== undefined) facts.endpoint_private_access = vpc.endpointPrivateAccess;
  return { kind: "open", facts };
}

function openFinding(rule: Rule, ctx: RuleCtx, record: EvidenceRecord, facts: Facts): Finding {
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: rule.band[0],
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [record.eid],
    mode: "state",
    title: facts.public_access_cidrs_wide === true ? TITLES.wide : TITLES.open,
    account: record.source.account,
    region: record.source.region,
    resources: [resourceOf(record)],
    evidence: [
      cite(record, [
        CHECKS.endpoint_public_access,
        CHECKS.public_access_cidrs_any,
        CHECKS.public_access_cidrs_wide,
        V6_PREFIX_FIELD,
      ]),
    ],
    facts,
    attack: { attck: ["T1133"], sources: [...SOURCES] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
  });
}

// I9 for one page: the record exists but answers no clause. Emitted UNOBSERVED (diff/lifecycle passes an
// engine-declared UNOBSERVED through; counts it in the coverage block and never renders the scope clean).
function undecidableFinding(rule: Rule, ctx: RuleCtx, record: EvidenceRecord, check: CheckId): Finding {
  const field = CHECKS[check].replace(/^material\./, "");
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: rule.band[0],
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.unknownInternet(`eks_${check}`, record.kind, record.observed_at, [record.eid]),
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: [record.eid, "undecidable"],
    mode: "state",
    title: TITLES.undecidable,
    account: record.source.account,
    region: record.source.region,
    resources: [resourceOf(record)],
    evidence: [cite(record, [CHECKS[check]])],
    facts: { decidable: false, undecided_check: check, collector: COLLECTOR, source_api: SOURCE_API },
    attack: { attck: ["T1133"], sources: [...SOURCES] },
    exposure: graded.exposure,
    floor: graded.floor,
    ceiling: graded.ceiling,
    coverage_note: `${SOURCE_API} page carries no ${field} (collector ${COLLECTOR})`,
  });
  return { ...f, state: "UNOBSERVED" };
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

export const V014A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Public cluster API endpoints",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["high", "high"],
  sources: [...SOURCES],
  needs: ["eks.cluster"],
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-014a/pos/public-endpoint-any-ipv4.json",
      "fixtures/rules/V-014a/pos/public-endpoint-any-ipv6.json",
      "fixtures/rules/V-014a/pos/public-endpoint-two-halves.json",
      "fixtures/rules/V-014a/pos/endpoint-fields-absent-unobserved.json",
    ],
    negative: ["fixtures/rules/V-014a/neg/restricted-cidrs-and-public-off.json"],
    empty: ["fixtures/rules/V-014a/empty/eks-receipt-failed.json"],
  },
  evaluate(ctx) {
    const out: Finding[] = [];
    for (const record of [...ctx.snapshot.byKind("eks.cluster")].sort(byEid)) {
      const v = verdictOf(record);
      if (v.kind === "open") out.push(openFinding(V014A, ctx, record, v.facts));
      else if (v.kind === "undecidable") out.push(undecidableFinding(V014A, ctx, record, v.check));
    }
    return out;
  },
  fingerprint(f) {
    const ref = f.evidence[0]?.ref ?? "";
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), f.facts.decidable === false ? [ref, "undecidable"] : [ref]);
  },
};
