import type { Facts, Finding, Sev, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { HOURS_PER_MONTH, VULN_PRICES as PRICES } from "../../vulns/prices.js";
import { CHECK_SOURCES as SOURCES_OF, SUPPORT_WINDOW_DAYS, type VulnLifeFact } from "../../vulns/view.js";
import { checkCoverage } from "../engine.js";
import { type AnyVerifiedFact, verifiedValue } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { absentChecks, byEid, emitVuln, sourceGaps, usableRecord } from "./shared.js";

// V-048 End of support and out-of-date platforms.
const RULE_ID = "V-048";
const VERSION = "1.0";
const SOURCES = ["attck T1190", "attck T1195"] as const;
const DAY_MS = 86_400_000;

export const CODES = {
  eks: "EKS_SUPPORT",
  blocked: "EKS_UPGRADE_BLOCKED",
  engine: "ENGINE_SUPPORT",
  runtime: "RUNTIME_DEPRECATED",
  os: "OS_END_OF_LIFE",
  ami: "AMI_OLD",
  image: "IMAGE_STALE",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  eks: "Kubernetes version is in or near the end of standard support",
  blocked: "Kubernetes upgrade is blocked by a readiness error",
  engine: "Managed database or data service version is in or near the end of support",
  runtime: "Function runtime or platform is deprecated or retiring",
  os: "Operating system release is past its end of life",
  ami: "Machine image in use is deprecated or old",
  image: "Running container image is old and has fixes waiting",
} as const;

const t = (c: keyof typeof TITLES): readonly string[] => [TITLES[c]];

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.eks, mode: "state", needs: ["eks.cluster", "sw.platform"], titles: t("eks") },
  { id: CODES.blocked, mode: "state", needs: ["eks.cluster", "sw.platform"], titles: t("blocked") },
  { id: CODES.engine, mode: "state", needs: ["sw.platform"], titles: t("engine") },
  { id: CODES.runtime, mode: "state", needs: ["sw.platform"], titles: t("runtime") },
  { id: CODES.os, mode: "state", needs: ["sw.platform"], titles: t("os") },
  { id: CODES.ami, mode: "state", needs: ["ec2.image", "sw.platform"], titles: t("ami") },
  { id: CODES.image, mode: "state", needs: ["sw.image"], titles: t("image") },
];

const TITLE_OF: Readonly<Record<Code, string>> = {
  EKS_SUPPORT: TITLES.eks,
  EKS_UPGRADE_BLOCKED: TITLES.blocked,
  ENGINE_SUPPORT: TITLES.engine,
  RUNTIME_DEPRECATED: TITLES.runtime,
  OS_END_OF_LIFE: TITLES.os,
  AMI_OLD: TITLES.ami,
  IMAGE_STALE: TITLES.image,
};

const ENGINES: ReadonlySet<string> = new Set([
  "rds",
  "aurora",
  "docdb",
  "neptune",
  "elasticache",
  "memorydb",
  "opensearch",
  "msk",
  "mq",
]);
const PRODUCTS: Readonly<Record<Code, (p: string) => boolean>> = {
  EKS_SUPPORT: (p) => p === "eks",
  EKS_UPGRADE_BLOCKED: (p) => p === "eks",
  ENGINE_SUPPORT: (p) => ENGINES.has(p),
  RUNTIME_DEPRECATED: (p) => p === "lambda" || p === "beanstalk",
  OS_END_OF_LIFE: (p) => p === "os",
  AMI_OLD: (p) => p === "ami",
  IMAGE_STALE: (p) => p === "image",
};

/** Whole days from the run's UTC date to a date (negative once it has passed). */
function daysTo(date: string, now: string): number {
  return Math.round((Date.parse(`${date}T00:00:00Z`) - Date.parse(`${now.slice(0, 10)}T00:00:00Z`)) / DAY_MS);
}

function pastEnd(f: VulnLifeFact, now: string): boolean {
  if (f.extended_ends !== undefined) return daysTo(f.extended_ends, now) < 0;
  if (f.support_ends !== undefined) return daysTo(f.support_ends, now) < 0;
  return false;
}

interface Verdict {
  fires: boolean;
  severity: Sev;
  facts: Facts;
  basis?: readonly AnyVerifiedFact[];
}

const NO: Verdict = { fires: false, severity: "low", facts: {} };

function judge(code: Code, f: VulnLifeFact, ctx: RuleCtx): Verdict {
  const now = ctx.clock.now;
  const vulns = ctx.policy.policy.vulns;
  const left = f.support_ends === undefined ? undefined : daysTo(f.support_ends, now);
  const near = left !== undefined && left <= SUPPORT_WINDOW_DAYS;
  const past = pastEnd(f, now);
  const base: Facts = {
    product: f.product,
    source: f.source,
    exposure: f.exposure,
    past_end: past,
    ...(left === undefined ? {} : { days_left: left }),
    ...(f.in_extended === undefined ? {} : { in_extended: f.in_extended }),
    ...(f.deprecated === undefined ? {} : { deprecated: f.deprecated }),
  };
  switch (code) {
    case CODES.eks: {
      if (f.in_extended !== true && !near) return NO;
      const extra = Math.round((PRICES.eksExtendedSupportHour - PRICES.eksStandardSupportHour) * HOURS_PER_MONTH);
      const total = Math.round(PRICES.eksExtendedSupportHour * HOURS_PER_MONTH);
      return {
        fires: true,
        severity: past ? "high" : "medium",
        facts: {
          ...base,
          extended_billing: f.in_extended === true,
          extended_extra_month_usd: extra,
          extended_month_usd: total,
        },
      };
    }
    case CODES.blocked:
      return { fires: true, severity: "low", facts: base };
    case CODES.engine:
      if (f.deprecated !== true && f.in_extended !== true && !near) return NO;
      return { fires: true, severity: past && f.exposure === "internet" ? "high" : "medium", facts: base };
    case CODES.runtime: {
      const retiring = f.extended_ends !== undefined && daysTo(f.extended_ends, now) <= SUPPORT_WINDOW_DAYS;
      if (f.deprecated !== true && !near && !retiring) return NO;
      return { fires: true, severity: "medium", facts: base };
    }
    case CODES.os:
      if (left === undefined || left >= 0) return NO;
      return { fires: true, severity: f.exposure === "internet" ? "high" : "medium", facts: base };
    case CODES.ami: {
      const ageFact = ctx.facts.use.ageDays(f.since);
      const age = verifiedValue(ageFact);
      if (f.deprecated !== true && (age === undefined || age <= vulns.ami_max_age_days)) return NO;
      return {
        fires: true,
        severity: "low",
        facts: { ...base, max_age_days: vulns.ami_max_age_days, ...(age === undefined ? {} : { age_days: age }) },
        basis: [ageFact],
      };
    }
    case CODES.image: {
      const ageFact = ctx.facts.use.ageDays(f.since);
      const age = verifiedValue(ageFact);
      const fixable = f.fixable_high ?? 0;
      if (age === undefined || age <= vulns.image_max_age_days || fixable === 0) return NO;
      return {
        fires: true,
        severity: "low",
        facts: { ...base, max_age_days: vulns.image_max_age_days, age_days: age, fixable_high: fixable },
        basis: [ageFact],
      };
    }
  }
}

export const V048: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "End of support and out-of-date platforms",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["eks.cluster", "sw.platform", "ec2.image", "sw.image"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-26",
  fixtures: {
    positive: [
      "fixtures/rules/V-048/pos/eks-extended-and-engine-past-end.json",
      "fixtures/rules/V-048/pos/runtime-os-ami-and-image.json",
    ],
    negative: ["fixtures/rules/V-048/neg/supported-and-young.json"],
    empty: [
      "fixtures/rules/V-048/empty/no-scanner-result.json",
      "fixtures/rules/V-048/empty/platform-source-denied.json",
    ],
  },
  evaluate(ctx) {
    const life = ctx.vulns?.lifecycle;
    if (life === undefined) return [];
    const live = new Set(checkCoverage(V048, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    const out: Finding[] = [];
    for (const fact of [...life].sort(byEid)) {
      const code = fact.check as Code;
      if (!live.has(code) || !PRODUCTS[code](fact.product)) continue;
      const record = usableRecord(ctx, fact.eid);
      if (record === undefined) continue;
      const v = judge(code, fact, ctx);
      if (!v.fires) continue;
      const internetFact =
        fact.exposure === "unknown"
          ? ctx.facts.reach.unknownInternet("vuln_lifecycle_exposure_unknown", record.kind, record.observed_at, [
              record.eid,
            ])
          : ctx.facts.reach.internet(fact.exposure === "internet", record.kind, record.observed_at, [record.eid]);
      out.push(
        emitVuln(V048, ctx, {
          check: code,
          title: TITLE_OF[code],
          record,
          severity: v.severity,
          conditionKeys: [code, `account:${record.source.account}`, `record:${record.eid}`],
          facts: v.facts,
          internet: fact.exposure === "internet",
          internetFact,
          ...(v.basis === undefined ? {} : { basis: v.basis }),
          sources: SOURCES,
        }),
      );
    }
    return out;
  },
  // No lifecycle facts this run (no producer built them): every check is unobserved, whatever the platform receipts
  // say.
  unobserved: (ctx) =>
    ctx.vulns?.lifecycle === undefined
      ? absentChecks(RULE_ID, CHECKS)
      : CHECKS.flatMap((c) => sourceGaps(ctx, RULE_ID, c, SOURCES_OF[c.id as Code])),
  fingerprint(f): Sha256Hex {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
      String(f.facts.check),
      `account:${f.account}`,
      `record:${f.evidence[0]?.ref ?? ""}`,
    ]);
  },
};
