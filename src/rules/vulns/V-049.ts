import type { Facts, Finding, Sev, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { rank } from "../../vulns/rank.js";
import { factsOfView, CHECK_SOURCES as SOURCES_OF, type VulnUpdate } from "../../vulns/view.js";
import { checkCoverage } from "../engine.js";
import { type AnyVerifiedFact, verified } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { absentChecks, bandRank, byEid, capSeverity, emitVuln, sourceGaps, usableRecord } from "./shared.js";

// V-049 AWS security update waiting. Updates AWS itself has published for a service the estate runs and that nobody has
// applied.
const RULE_ID = "V-049";
const VERSION = "1.0";
const SOURCES = ["attck T1190", "attck T1068"] as const;

export const CODES = {
  cache: "CACHE_SECURITY_UPDATE",
  db: "DB_MAINTENANCE_PENDING",
  search: "SEARCH_SOFTWARE_UPDATE",
  patches: "PATCHES_MISSING",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  cache: "Cache service has a security update waiting",
  db: "Database has maintenance waiting",
  search: "Search domain has a software update waiting",
  patches: "Instance is missing security patches",
} as const;

const t = (c: keyof typeof TITLES): readonly string[] => [TITLES[c]];

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.cache, mode: "state", needs: ["sw.platform"], titles: t("cache") },
  { id: CODES.db, mode: "state", needs: ["sw.platform"], titles: t("db") },
  { id: CODES.search, mode: "state", needs: ["sw.platform"], titles: t("search") },
  { id: CODES.patches, mode: "state", needs: ["sw.package"], titles: t("patches") },
];

const TITLE_OF: Readonly<Record<Code, string>> = {
  CACHE_SECURITY_UPDATE: TITLES.cache,
  DB_MAINTENANCE_PENDING: TITLES.db,
  SEARCH_SOFTWARE_UPDATE: TITLES.search,
  PATCHES_MISSING: TITLES.patches,
};

const passed = (when: string | null, now: string): boolean => when !== null && Date.parse(when) < Date.parse(now);

interface Verdict {
  fires: boolean;
  severity: Sev;
  facts: Facts;
  basis?: readonly AnyVerifiedFact[];
}

function judge(u: VulnUpdate, ctx: RuleCtx): Verdict {
  const now = ctx.clock.now;
  switch (u.check) {
    case "CACHE_SECURITY_UPDATE": {
      const late = passed(u.recommended_apply_by, now);
      const severity: Sev =
        u.severity === "critical" ? (late ? "high" : "medium") : u.severity === "important" ? "medium" : "low";
      return {
        fires: true,
        severity,
        facts: { service: u.service, aws_severity: u.severity ?? "none", past_apply_by: late },
        basis: [
          verified("use", "aws_update_past_apply_by", late, {
            source: "vulns.updates",
            kind: "vulns",
            observed_at: now,
            refs: [u.eid],
          }),
        ],
      };
    }
    case "DB_MAINTENANCE_PENDING": {
      const forced = passed(u.forced_apply_date, now);
      return {
        fires: true,
        severity: forced ? "medium" : "low",
        facts: { action: u.action, past_forced_date: forced },
        basis: [
          verified("use", "aws_update_past_forced_date", forced, {
            source: "vulns.updates",
            kind: "vulns",
            observed_at: now,
            refs: [u.eid],
          }),
        ],
      };
    }
    case "SEARCH_SOFTWARE_UPDATE": {
      const scheduled = u.automated_update_date !== null;
      return {
        fires: true,
        severity: scheduled ? "low" : "medium",
        facts: { update_scheduled: scheduled },
        basis: [
          verified("use", "aws_update_scheduled", scheduled, {
            source: "vulns.updates",
            kind: "vulns",
            observed_at: now,
            refs: [u.eid],
          }),
        ],
      };
    }
    case "PATCHES_MISSING": {
      if (u.patches === 0) return { fires: false, severity: "low", facts: {} };
      const basis: AnyVerifiedFact[] = u.cves.flatMap((f) => [
        ctx.facts.use.vulnRunning({ eid: u.eid, facts: f }),
        ctx.facts.use.vulnExploited({ eid: u.eid, facts: f }),
        ctx.facts.reach.vulnExposure({ eid: u.eid, facts: f }),
        ctx.facts.reach.vulnPower({ eid: u.eid, facts: f }),
      ]);
      // Each CVE id is ranked as a confirmed match with the AWS-update row as its floor; the worst decides.
      const ranks = u.cves.map((f) =>
        rank(factsOfView(f), { confidence: "confirmed", basis: "distro_advisory" }, { aws_update_waiting: true }),
      );
      const floor = rank(
        {
          exploited: "none",
          exposure: "inside",
          power: "little",
          impact: "unknown",
          running: "running",
          malicious: null,
        },
        { confidence: "confirmed", basis: "distro_advisory" },
        { aws_update_waiting: true },
      );
      const best = [...ranks, floor].reduce((a, b) => (bandRank(b.band) < bandRank(a.band) ? b : a));
      return {
        fires: true,
        severity: capSeverity(best.severity, "high"),
        facts: {
          patches: u.patches,
          cves: u.cves.length,
          kev: u.cves.filter((f) => f.strength === "kev").length,
          band: best.band,
          row: best.row,
        },
        basis,
      };
    }
  }
}

export const V049: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "AWS security update waiting",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["sw.platform", "sw.package"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-27",
  fixtures: {
    positive: ["fixtures/rules/V-049/pos/cache-db-search-and-patches.json"],
    negative: ["fixtures/rules/V-049/neg/nothing-pending.json"],
    empty: ["fixtures/rules/V-049/empty/no-scanner-result.json", "fixtures/rules/V-049/empty/data-source-denied.json"],
  },
  evaluate(ctx) {
    const updates = ctx.vulns?.updates;
    if (updates === undefined) return [];
    const live = new Set(checkCoverage(V049, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    const out: Finding[] = [];
    for (const u of [...updates].sort(byEid)) {
      if (!live.has(u.check)) continue;
      const record = usableRecord(ctx, u.eid);
      if (record === undefined) continue;
      const v = judge(u, ctx);
      if (!v.fires) continue;
      out.push(
        emitVuln(V049, ctx, {
          check: u.check,
          title: TITLE_OF[u.check],
          record,
          severity: v.severity,
          conditionKeys: [u.check, `account:${record.source.account}`, `record:${record.eid}`],
          facts: v.facts,
          internet: false,
          ...(v.basis === undefined ? {} : { basis: v.basis }),
          sources: SOURCES,
        }),
      );
    }
    return out;
  },
  // No pending-update facts this run: every check is unobserved.
  unobserved: (ctx) =>
    ctx.vulns?.updates === undefined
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
