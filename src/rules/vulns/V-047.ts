import type { EventRecord, EvidenceCitation, EvidenceRecord, Finding, Sev, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { mayOpenCase } from "../../vulns/case-seed.js";
import type { VulnItem } from "../../vulns/view.js";
import { cite, citeEvent } from "../build.js";
import { checkCoverage } from "../engine.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import {
  byEid,
  capSeverity,
  citePath,
  commonFacts,
  emitVuln,
  hereLastAt,
  judged,
  presentItem,
  rankItem,
  sourceGaps,
  sourcesOfCheck,
  usableRecord,
  vulnGradingBasis,
  withoutKnowledge,
} from "./shared.js";

// V-047 Exploited or exploitable vulnerability with a path to harm. Not never-quiet: its exceptions follow the kernel's
// V-047 floor row.
const RULE_ID = "V-047";
const VERSION = "1.0";
const SOURCES = ["attck T1190", "attck T1195.002", "attck T1068", "attck T1203"] as const;

export const CODES = {
  exposed: "EXPLOITED_EXPOSED",
  powerful: "EXPLOITED_POWERFUL",
  takeover: "TAKEOVER_EXPOSED_POWERFUL",
  here: "EXPLOITATION_HERE",
  malicious: "MALICIOUS_PACKAGE",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  exposed: "Vulnerability exploited in the wild on software open to the internet",
  powerful: "Vulnerability exploited in the wild on software with powerful access",
  takeover: "Public exploit for a takeover flaw on exposed software with powerful access",
  here: "Signs of an attack on a resource with a known vulnerability",
  malicious: "Proven malicious package is running",
} as const;

/** Every check, for policy/bind.ts CLASS_ACCEPTANCE_REFUSED (held equal by V-047.test.ts). */
export const NO_CLASS_ACCEPTANCE: readonly Code[] = Object.values(CODES);

const t = (c: keyof typeof TITLES): readonly string[] => [TITLES[c]];
const INVENTORY = { needs: ["sw.package"], optional: ["sw.platform", "sw.image"] } as const;

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.exposed, mode: "state", ...INVENTORY, titles: t("exposed") },
  { id: CODES.powerful, mode: "state", ...INVENTORY, titles: t("powerful") },
  { id: CODES.takeover, mode: "state", ...INVENTORY, titles: t("takeover") },
  {
    id: CODES.here,
    mode: "state",
    needs: ["guardduty.finding", "sw.package"],
    optional: ["sw.platform", "sw.image"],
    titles: t("here"),
  },
  { id: CODES.malicious, mode: "state", needs: ["sw.package"], titles: t("malicious") },
];

const TITLE_OF: Readonly<Record<Code, string>> = {
  EXPLOITED_EXPOSED: TITLES.exposed,
  EXPLOITED_POWERFUL: TITLES.powerful,
  TAKEOVER_EXPOSED_POWERFUL: TITLES.takeover,
  EXPLOITATION_HERE: TITLES.here,
  MALICIOUS_PACKAGE: TITLES.malicious,
};

const ARTEFACT_BASES: ReadonlySet<string> = new Set([
  "malicious_artefact_hash",
  "malicious_registry",
  "malicious_squat_version",
]);

/** The checks a match satisfies, before the band after confidence is considered. */
export function checksOfMatch(i: Pick<VulnItem, "match" | "facts">): Code[] {
  const f = i.facts;
  const running = f.running === "running";
  const out: Code[] = [];
  if (f.malicious === "artefact" && ARTEFACT_BASES.has(i.match.basis)) {
    if (running) out.push(CODES.malicious);
    return out;
  }
  if (f.malicious !== null) return out;
  const wild = f.exploited === "wild";
  const reach = f.exposure === "internet" || (f.exposure === "unknown" && wild);
  const admin = f.power === "admin_or_jewel";
  if (wild && running && reach) out.push(CODES.exposed);
  if (wild && running && admin) out.push(CODES.powerful);
  if (f.exploited === "public" && running && f.impact === "takeover" && f.exposure === "internet" && admin) {
    out.push(CODES.takeover);
  }
  if (f.exploited === "here") out.push(CODES.here);
  return out;
}

function hereCitations(ctx: RuleCtx, refs: readonly string[]): EvidenceCitation[] {
  const events = new Map<string, EventRecord>(ctx.events.map((e) => [e.tid, e]));
  const out: EvidenceCitation[] = [];
  for (const ref of [...new Set(refs)].sort()) {
    if (ref.startsWith("t/")) {
      const e = events.get(ref);
      if (e !== undefined) out.push(citeEvent(e, ["event_name", "event_source"]));
    } else {
      const rec: EvidenceRecord | undefined = ctx.snapshot.byEid(ref as EvidenceRecord["eid"]);
      if (rec !== undefined) out.push(cite(rec, ["material.Type"]));
    }
  }
  return out;
}

// The checks a match files, each with the match it is ranked by: the sign here as the match stands, and the present
// state as presentItem judges it (the same match unless every sign here is history).
function rowsOf(ctx: RuleCtx, item: VulnItem): [Code, VulnItem][] {
  const present = presentItem(ctx, item);
  if (present === item) return checksOfMatch(item).map((c) => [c, item]);
  const here: [Code, VulnItem][] = checksOfMatch(item)
    .filter((c) => c === CODES.here)
    .map((c) => [c, item]);
  return [...here, ...checksOfMatch(present).map((c): [Code, VulnItem] => [c, present])];
}

function keys(code: string, account: string, eid: string, advisory: string, identity_h: string): string[] {
  return [code, `account:${account}`, `record:${eid}`, `advisory:${advisory}`, `identity:${identity_h}`];
}

export const V047: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Exploited or exploitable vulnerability with a path to harm",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["sw.package", "guardduty.finding"],
  checkFact: "check",
  checks: CHECKS,
  // As V-046: a denied source never hides behind one that answered, so each check declares a gap for every source it
  // can be raised from.
  unwired: (ctx) => withoutKnowledge(ctx, CHECKS),
  unobserved: (ctx) => CHECKS.flatMap((c) => sourceGaps(ctx, RULE_ID, c, sourcesOfCheck(c), { off: "skip" })),
  remediation: "R-25",
  fixtures: {
    positive: [
      "fixtures/rules/V-047/pos/exploited-exposed-and-powerful.json",
      "fixtures/rules/V-047/pos/exploitation-here.json",
      "fixtures/rules/V-047/pos/malicious-package.json",
    ],
    negative: ["fixtures/rules/V-047/neg/private-package-and-held.json"],
    empty: [
      "fixtures/rules/V-047/empty/no-scanner-result.json",
      "fixtures/rules/V-047/empty/package-source-denied.json",
    ],
  },
  evaluate(ctx) {
    if (ctx.vulns === undefined || ctx.vulnKnowledgeMissing === true) return [];
    const live = new Set(checkCoverage(V047, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    const out: Finding[] = [];
    for (const whole of [...judged(ctx)].sort(byEid)) {
      const record = usableRecord(ctx, whole.eid);
      if (record === undefined) continue;
      for (const [code, item] of rowsOf(ctx, whole)) {
        const ranked = rankItem(item);
        // After the confidence rule the table must still say This week or above; below that it is V-046's alone.
        if (ranked.severity !== "high" && ranked.severity !== "critical") continue;
        if (!live.has(code)) continue;
        const extra: EvidenceCitation[] = [];
        let hereCount = 0;
        if (code === CODES.here) {
          const here = hereCitations(ctx, item.facts.here);
          if (here.length === 0) continue;
          hereCount = here.length;
          extra.push(...here);
        }
        extra.push(...citePath(ctx, item.facts.path));
        const base = commonFacts(item, ranked);
        const caseSeed =
          code === CODES.malicious &&
          mayOpenCase(item.match, { corroborated: item.corroborated, held: item.held }) === "suspected";
        const severity: Sev = code === CODES.malicious ? "critical" : capSeverity(ranked.severity, "critical");
        const { basis, internetFact } = vulnGradingBasis(ctx, item, record);
        out.push(
          emitVuln(V047, ctx, {
            check: code,
            title: TITLE_OF[code],
            record,
            severity,
            conditionKeys: keys(code, record.source.account, record.eid, item.match.advisory, String(base.identity_h)),
            facts: {
              ...base,
              ...(code === CODES.malicious ? { corroborated: item.corroborated, case_seed: caseSeed } : {}),
              ...(code === CODES.here ? { here_records: hereCount, ...hereLastAt(ctx, item.facts.here) } : {}),
            },
            extra,
            internet: item.facts.exposure === "internet",
            internetFact,
            basis,
            sources: SOURCES,
          }),
        );
      }
    }
    return out;
  },
  fingerprint(f): Sha256Hex {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      keys(
        String(f.facts.check),
        f.account,
        f.evidence[0]?.ref ?? "",
        String(f.facts.advisory),
        String(f.facts.identity_h),
      ),
    );
  },
};
