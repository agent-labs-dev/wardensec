import type { Facts, Finding, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { MALICIOUS_BASES } from "../../vulns/match/confidence.js";
import { BANDS, type Band, rank } from "../../vulns/rank.js";
import { factsOfView } from "../../vulns/view.js";
import { checkCoverage } from "../engine.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import {
  advisoryLabel,
  bandRank,
  byEid,
  capSeverity,
  citePath,
  citeRecord,
  commonFacts,
  emitVuln,
  judged,
  MAX_CITED,
  presentItem,
  rankItem,
  sourceGaps,
  sourcesOfCheck,
  usableRecord,
  vulnGradingBasis,
  withoutKnowledge,
} from "./shared.js";

// V-046 Known vulnerability in running software. One finding per match: an advisory that applies to a resource, ranked
// by the decision table of 5.2 (src/vulns/rank.ts, written once) and pinned there, so the finding's severity is the
// table's word and calibration cannot move it.
const RULE_ID = "V-046";
const VERSION = "1.0";
const SOURCES = ["attck T1190", "attck T1203", "attck T1068", "attck T1210"] as const;
export const DAY_MS = 24 * 3_600_000;

export const CODES = {
  package: "PACKAGE_VULNERABLE",
  platform: "PLATFORM_VULNERABLE",
  image: "IMAGE_DECLARED_VULNERABLE",
  code: "CODE_WEAKNESS",
  name: "MALICIOUS_NAME_MATCH",
  today: "NEW_TODAY",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  package: "Known vulnerability in an installed package",
  platform: "Known vulnerability in a platform component",
  image: "Image tag falls in a vulnerable version range",
  code: "Code weakness found in a function",
  name: "Package name is listed as malicious on the public registry",
  today: "New advisory today matches software in the environment",
} as const;

const t = (c: keyof typeof TITLES): readonly string[] => [TITLES[c]];

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.package, mode: "state", needs: ["sw.package"], titles: t("package") },
  { id: CODES.platform, mode: "state", needs: ["sw.platform"], titles: t("platform") },
  { id: CODES.image, mode: "state", needs: ["sw.image"], titles: t("image") },
  { id: CODES.code, mode: "state", needs: ["insp.finding"], titles: t("code") },
  { id: CODES.name, mode: "state", needs: ["sw.package"], titles: t("name") },
  { id: CODES.today, mode: "state", needs: ["sw.package"], optional: ["sw.platform", "sw.image"], titles: t("today") },
];

const PLATFORM_TARGETS: ReadonlySet<string> = new Set(["kernel", "engine", "k8s"]);

/** Which check a match belongs to, or none when another rule owns it. */
export function checkOfMatch(i: Parameters<typeof rankItem>[0]): Code | null {
  const m = i.match;
  if (m.basis === "malicious_name_only") return CODES.name;
  if (MALICIOUS_BASES.has(m.basis) && i.facts.running === "running") return null;
  if (m.basis === "declared_image") return CODES.image;
  if (PLATFORM_TARGETS.has(m.target)) return CODES.platform;
  return CODES.package;
}

const TITLE_OF: Readonly<Record<Code, string>> = {
  PACKAGE_VULNERABLE: TITLES.package,
  PLATFORM_VULNERABLE: TITLES.platform,
  IMAGE_DECLARED_VULNERABLE: TITLES.image,
  CODE_WEAKNESS: TITLES.code,
  MALICIOUS_NAME_MATCH: TITLES.name,
  NEW_TODAY: TITLES.today,
};

function matchKeys(code: string, account: string, eid: string, advisory: string, identity_h: string): string[] {
  return [code, `account:${account}`, `record:${eid}`, `advisory:${advisory}`, `identity:${identity_h}`];
}

function matchFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const out: Finding[] = [];
  // Each match as its present state is judged: a sign of exploitation here that is history does not rank it.
  const items = [...judged(ctx)].sort(byEid).map((i) => presentItem(ctx, i));
  for (const item of items) {
    const code = checkOfMatch(item);
    if (code === null || code === CODES.today || !live.has(code)) continue;
    const record = usableRecord(ctx, item.eid);
    if (record === undefined) continue;
    const ranked = rankItem(item);
    const facts = commonFacts(item, ranked);
    const { basis, internetFact } = vulnGradingBasis(ctx, item, record);
    out.push(
      emitVuln(rule, ctx, {
        check: code,
        title: TITLE_OF[code],
        record,
        severity: capSeverity(ranked.severity, "high"),
        conditionKeys: matchKeys(
          code,
          record.source.account,
          record.eid,
          item.match.advisory,
          String(facts.identity_h),
        ),
        facts,
        extra: citePath(ctx, item.facts.path),
        internet: item.facts.exposure === "internet",
        internetFact,
        basis,
        sources: SOURCES,
      }),
    );
  }
  return out;
}

function codeFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const item of [...(ctx.vulns?.code ?? [])].sort(byEid)) {
    const record = usableRecord(ctx, item.eid);
    if (record === undefined || record.kind !== "insp.finding") continue;
    // The impact is the one the record carries (its CWE ids, src/vulns/cwe.ts), not whatever the caller passed.
    const impact = record.material.code_impact;
    const facts = {
      ...item.facts,
      impact: impact === "takeover" || impact === "partial" || impact === "unknown" ? impact : item.facts.impact,
    };
    const ranked = rank(factsOfView(facts), { confidence: "confirmed", basis: "ecosystem_advisory" });
    const { basis, internetFact } = vulnGradingBasis(ctx, { eid: item.eid, facts }, record);
    out.push(
      emitVuln(rule, ctx, {
        check: CODES.code,
        title: TITLES.code,
        record,
        severity: capSeverity(ranked.severity, "high"),
        conditionKeys: [CODES.code, `account:${record.source.account}`, `record:${record.eid}`],
        facts: {
          confidence: ranked.confidence,
          band: ranked.band,
          table_band: ranked.table_band,
          row: ranked.row,
          exploited: facts.exploited,
          exposure: facts.exposure,
          exposure_unknown: facts.exposure === "unknown",
          power: facts.power,
          impact: facts.impact,
          running: facts.running,
          fix_available: item.fix_available,
        },
        extra: citePath(ctx, item.facts.path),
        internet: facts.exposure === "internet",
        internetFact,
        basis,
        sources: SOURCES,
      }),
    );
  }
  return out;
}

function todayFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const now = Date.parse(ctx.clock.now);
  const groups = new Map<string, { band: Band; rank: number; items: ReturnType<typeof judged> }>();
  for (const item of judged(ctx)) {
    const first = Date.parse(item.first_in_feed);
    if (Number.isNaN(first) || first > now || now - first > DAY_MS) continue;
    if (advisoryLabel(item.group) === undefined || usableRecord(ctx, item.eid) === undefined) continue;
    const r = rankItem(item);
    const g = groups.get(item.group) ?? { band: "long_tail" as Band, rank: BANDS.length, items: [] };
    g.items.push(item);
    if (bandRank(r.band) < g.rank) {
      g.rank = bandRank(r.band);
      g.band = r.band;
    }
    groups.set(item.group, g);
  }
  const out: Finding[] = [];
  for (const group of [...groups.keys()].sort()) {
    const g = groups.get(group);
    if (g === undefined) continue;
    const items = [...g.items].sort(byEid);
    // The best-ranked match leads: its record is the one the finding is filed on.
    const lead = items.find((i) => bandRank(rankItem(i).band) === g.rank) ?? items[0];
    if (lead === undefined) continue;
    const leadRank = rankItem(lead);
    const records = [...new Map(items.map((i) => [i.eid, usableRecord(ctx, i.eid)])).values()]
      .filter((r): r is NonNullable<typeof r> => r !== undefined)
      .sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
    const leadRecord = usableRecord(ctx, lead.eid);
    if (leadRecord === undefined) continue;
    const rest = records.filter((r) => r.eid !== leadRecord.eid).slice(0, MAX_CITED - 1);
    const facts: Facts = {
      group,
      matches: items.length,
      resources: records.length,
      accounts: new Set(records.map((r) => r.source.account)).size,
      band: g.band,
      row: leadRank.row,
      exploited: lead.facts.exploited,
      exposure: lead.facts.exposure,
      power: lead.facts.power,
      running: lead.facts.running,
      kev: lead.facts.strength === "kev",
    };
    const { basis, internetFact } = vulnGradingBasis(ctx, lead, leadRecord);
    out.push(
      emitVuln(rule, ctx, {
        check: CODES.today,
        title: TITLES.today,
        record: leadRecord,
        severity: capSeverity(leadRank.severity, "high"),
        conditionKeys: [CODES.today, `group:${group}`],
        facts,
        extra: rest.map((r) => citeRecord(r)),
        internet: lead.facts.exposure === "internet",
        internetFact,
        basis,
        sources: SOURCES,
      }),
    );
  }
  return out;
}

export const V046: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Known vulnerability in running software",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["info", "high"],
  sources: [...SOURCES],
  needs: ["sw.package", "sw.platform", "sw.image", "insp.finding"],
  checkFact: "check",
  checks: CHECKS,
  // The engine judges a need on the best state of every source that vouches for it, so a denied Inspector read could
  // hide behind an SSM read that answered and let an Inspector-raised finding resolve (losing sight is not a fix).
  unwired: (ctx) => withoutKnowledge(ctx, CHECKS),
  unobserved: (ctx) => CHECKS.flatMap((c) => sourceGaps(ctx, RULE_ID, c, sourcesOfCheck(c), { off: "skip" })),
  remediation: "R-24",
  fixtures: {
    positive: [
      "fixtures/rules/V-046/pos/package-and-platform.json",
      "fixtures/rules/V-046/pos/name-only-malicious.json",
      "fixtures/rules/V-046/pos/new-today.json",
    ],
    negative: ["fixtures/rules/V-046/neg/held-and-undecided.json"],
    empty: [
      "fixtures/rules/V-046/empty/no-scanner-result.json",
      "fixtures/rules/V-046/empty/package-source-denied.json",
    ],
  },
  evaluate(ctx) {
    if (ctx.vulns === undefined || ctx.vulnKnowledgeMissing === true) return [];
    const live = new Set(checkCoverage(V046, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    return [
      ...matchFindings(V046, ctx, live),
      ...(live.has(CODES.code) ? codeFindings(V046, ctx) : []),
      ...(live.has(CODES.today) ? todayFindings(V046, ctx) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    const major = ruleMajor(VERSION);
    const rec = f.evidence[0]?.ref ?? "";
    switch (f.facts.check) {
      case CODES.today:
        return fingerprintFor(RULE_ID, major, [CODES.today, `group:${String(f.facts.group)}`]);
      case CODES.code:
        return fingerprintFor(RULE_ID, major, [CODES.code, `account:${f.account}`, `record:${rec}`]);
      default:
        return fingerprintFor(
          RULE_ID,
          major,
          matchKeys(String(f.facts.check), f.account, rec, String(f.facts.advisory), String(f.facts.identity_h)),
        );
    }
  },
};
