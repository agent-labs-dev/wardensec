import type { EvidenceRecord, Facts, Finding, Sev, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { type FixKey, priceOf } from "../../vulns/blind.js";
import type { ReceiptSource } from "../../vulns/receipts.js";
import type { VulnBlindRow } from "../../vulns/view.js";
import { CHECK_SOURCES as SOURCES_OF } from "../../vulns/view.js";
import { cite } from "../build.js";
import { checkCoverage } from "../engine.js";
import { factKey } from "../facts/scope.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { absentChecks, emitVuln, MAX_CITED, recordScope, sourceGaps, usableRecord } from "./shared.js";

// V-050 Vulnerability blind spots. Where the scanner cannot see, said once per account, region and option with the
// count of resources, the fix and what it costs (src/vulns/blind.ts, prices from src/setup/cost.ts), never once per
// resource.
const RULE_ID = "V-050";
const VERSION = "1.0";
const SOURCES = ["attck T1562.001", "attck T1190"] as const;
export const STALE_DAYS = 7;
const DAY_MS = 86_400_000;

export const CODES = {
  notEnabled: "INSPECTOR_NOT_ENABLED",
  notScanning: "INSPECTOR_NOT_SCANNING",
  ecrOff: "ECR_SCANNING_OFF",
  registry: "IMAGE_UNSCANNED_REGISTRY",
  unmanaged: "INSTANCE_NOT_MANAGED",
  stale: "INVENTORY_STALE",
  lost: "VISIBILITY_LOST",
  suppressed: "SCANNER_SUPPRESSED",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES = {
  notEnabled: "Amazon Inspector is off where software runs",
  notScanning: "Amazon Inspector is on but not scanning some resources",
  ecrOff: "Container image repositories have no scanning",
  registry: "Running images come from a registry no scanner reads",
  unmanaged: "Instances are managed by neither Systems Manager nor Inspector",
  stale: "Software inventory is more than a week old",
  lost: "Known vulnerabilities can no longer be seen",
  suppressed: "An Inspector filter hides findings on running resources",
} as const;

const t = (c: keyof typeof TITLES): readonly string[] => [TITLES[c]];

export const CHECKS: readonly CheckDecl[] = [
  // An explicit off response is useful even when software inventory or matching is unavailable.
  {
    id: CODES.notEnabled,
    mode: "state",
    needs: ["insp.status"],
    optional: ["ec2.instance", "sw.platform", "sw.image"],
    titles: t("notEnabled"),
  },
  { id: CODES.notScanning, mode: "state", needs: ["insp.coverage"], titles: t("notScanning") },
  { id: CODES.ecrOff, mode: "state", needs: ["sw.image"], titles: t("ecrOff") },
  { id: CODES.registry, mode: "state", needs: ["sw.image"], titles: t("registry") },
  { id: CODES.unmanaged, mode: "state", needs: ["sw.package"], titles: t("unmanaged") },
  { id: CODES.stale, mode: "state", needs: ["sw.package"], titles: t("stale") },
  // the matches kept open as "last seen affected" are platform matches today (src/vulns/open.ts): the check needs the
  // platform inventory, and the package inventory once its sweep keeps matches open too.
  { id: CODES.lost, mode: "state", needs: ["sw.platform"], optional: ["sw.package"], titles: t("lost") },
  { id: CODES.suppressed, mode: "state", needs: ["insp.filter"], titles: t("suppressed") },
];

const TITLE_OF: Readonly<Record<Code, string>> = {
  INSPECTOR_NOT_ENABLED: TITLES.notEnabled,
  INSPECTOR_NOT_SCANNING: TITLES.notScanning,
  ECR_SCANNING_OFF: TITLES.ecrOff,
  IMAGE_UNSCANNED_REGISTRY: TITLES.registry,
  INSTANCE_NOT_MANAGED: TITLES.unmanaged,
  INVENTORY_STALE: TITLES.stale,
  VISIBILITY_LOST: TITLES.lost,
  SCANNER_SUPPRESSED: TITLES.suppressed,
};

interface Place {
  check: Code;
  option: string;
  fix: FixKey;
}

const OWN_ECR: ReadonlySet<string> = new Set(["ecr_private", "ecr_pull_through"]);

/** Which check, option and fix a row belongs to, or none when another rule owns it (a coverage gap is V-025's). */
function placeOf(row: VulnBlindRow, rec: EvidenceRecord): Place | null {
  switch (row.row) {
    case "lost":
      return { check: CODES.lost, option: row.lost, fix: "restore_sight" };
    case "suppressed":
      return { check: CODES.suppressed, option: "inspector_filter", fix: "review_filter" };
    case "none":
      switch (row.reason) {
        case "inspector_off":
          if (row.resource === "instance") return { check: CODES.notEnabled, option: "ec2", fix: "inspector_ec2" };
          if (row.resource === "image") return { check: CODES.notEnabled, option: "ecr", fix: "inspector_ecr" };
          if (row.resource === "lambda") return { check: CODES.notEnabled, option: "lambda", fix: "inspector_lambda" };
          return null;
        case "inspector_not_scanning":
          return row.scan_status === "UNMANAGED_EC2_INSTANCE"
            ? { check: CODES.unmanaged, option: "unmanaged", fix: "ssm_agent" }
            : { check: CODES.notScanning, option: row.scan_status ?? "OTHER", fix: "inspector_coverage" };
        case "ssm_unmanaged":
          return { check: CODES.unmanaged, option: "unmanaged", fix: "ssm_agent" };
        case "inventory_stale":
          return { check: CODES.stale, option: "ssm", fix: "fresh_inventory" };
        case "registry_unscanned": {
          const cls = rec.kind === "sw.image" ? rec.material.registry_class : undefined;
          if (typeof cls !== "string") return null;
          return OWN_ECR.has(cls)
            ? { check: CODES.ecrOff, option: cls, fix: "ecr_scanning" }
            : { check: CODES.registry, option: cls, fix: "pull_through_cache" };
        }
        default:
          return null;
      }
  }
}

interface Group extends Place {
  account: string;
  place: string;
  region?: string;
  cluster?: string;
  records: Map<string, EvidenceRecord>;
  rows: number;
  reach: number;
  internet: boolean;
  fixNow: number;
  inspectorStatus?: EvidenceRecord | undefined;
}

function groupKey(p: Place, account: string, where: string): string {
  return [p.check, account, where, p.option].join("\u0000");
}

function addTo(
  groups: Map<string, Group>,
  p: Place,
  rec: EvidenceRecord,
  o: { reach: boolean; fixNow: boolean; internet?: boolean | undefined },
): void {
  const scope = recordScope(rec);
  const where = scope.cluster ?? scope.region ?? "?";
  const key = groupKey(p, scope.account, where);
  const g = groups.get(key) ?? {
    ...p,
    account: scope.account,
    place: where,
    ...(scope.cluster === undefined ? { region: where } : { cluster: where }),
    records: new Map<string, EvidenceRecord>(),
    rows: 0,
    reach: 0,
    internet: false,
    fixNow: 0,
  };
  if (!g.records.has(rec.eid)) {
    g.records.set(rec.eid, rec);
    g.rows += 1;
    if (o.reach) g.reach += 1;
    if (o.internet ?? o.reach) g.internet = true;
    if (o.fixNow) g.fixNow += 1;
  }
  groups.set(key, g);
}

function severityOf(g: Group): Sev {
  switch (g.check) {
    case CODES.stale:
      return "low";
    case CODES.lost:
      return g.fixNow > 0 ? "medium" : "low";
    case CODES.suppressed:
      return g.reach > 0 ? "medium" : "low";
    default:
      return g.reach > 0 ? "medium" : "info";
  }
}

// The cells' own staleness: the oldest scan or capture behind a source's read is more than a week old.
const STALE_SOURCES: readonly ReceiptSource[] = ["ssm", "inspector"];

function staleCellGroups(ctx: RuleCtx, groups: Map<string, Group>): void {
  const now = Date.parse(ctx.clock.now);
  for (const c of ctx.vulns?.cells ?? []) {
    const source = c.cell.slice("vuln.".length) as ReceiptSource;
    if (!STALE_SOURCES.includes(source) || c.oldest_scan === undefined) continue;
    if (now - Date.parse(c.oldest_scan) <= STALE_DAYS * DAY_MS) continue;
    const kind = source === "ssm" ? "sw.package" : "insp.status";
    const rec = ctx.snapshot.byKind(kind).find((r) => {
      const s = recordScope(r);
      return s.account === c.account && (s.cluster ?? s.region) === (c.cluster ?? c.region);
    });
    if (rec === undefined || usableRecord(ctx, rec.eid) === undefined) continue;
    addTo(groups, { check: CODES.stale, option: source, fix: "fresh_inventory" }, rec, { reach: false, fixNow: false });
  }
}

const ANSWERED: ReadonlySet<string> = new Set(["OK", "PARTIAL", "SKIPPED"]);
function inspectorAnswered(ctx: RuleCtx): boolean {
  return (ctx.vulns?.cells ?? []).some((c) => c.cell === "vuln.inspector" && ANSWERED.has(c.status));
}

const EC2_OFF: Place = { check: CODES.notEnabled, option: "ec2", fix: "inspector_ec2" };

function addEc2Off(ctx: RuleCtx, groups: Map<string, Group>): void {
  const scopeKey = (r: EvidenceRecord) => factKey("insp.status", r.source.account, r.source.region, "");
  const statuses = new Map(
    ctx.snapshot
      .byKind("insp.status")
      .filter(
        (r) =>
          r.material.account === r.source.account &&
          (r.material.state === "DISABLED" || r.material.ec2 === "DISABLED") &&
          usableRecord(ctx, r.eid) !== undefined,
      )
      .map((r) => [scopeKey(r), r]),
  );
  const alreadyCounted = new Set(groups.keys());
  for (const instance of ctx.snapshot.byKind("ec2.instance")) {
    const status = statuses.get(scopeKey(instance));
    if (status === undefined || usableRecord(ctx, instance.eid) === undefined) continue;
    const state = instance.material.State;
    if (state === null || typeof state !== "object" || Array.isArray(state) || state.Name !== "running") continue;
    const key = groupKey(EC2_OFF, instance.source.account, instance.source.region);
    if (!alreadyCounted.has(key)) {
      addTo(groups, EC2_OFF, instance, { reach: false, fixNow: false });
    }
    const group = groups.get(key);
    if (group !== undefined) group.inspectorStatus = status;
  }
}

function judged(ctx: RuleCtx, live: ReadonlySet<string>): Finding[] {
  const groups = new Map<string, Group>();
  for (const row of ctx.vulns?.blind ?? []) {
    const rec = usableRecord(ctx, row.eid);
    if (rec === undefined) continue;
    const p = placeOf(row, rec);
    if (p === null || !live.has(p.check)) continue;
    addTo(groups, p, rec, {
      reach: row.reach,
      fixNow: row.row === "lost" && row.fix_now,
      internet: ctx.vulnEc2BlindInternet?.[row.eid],
    });
  }
  if (live.has(CODES.notEnabled)) addEc2Off(ctx, groups);
  if (live.has(CODES.stale) && ctx.vulns?.blind !== undefined) staleCellGroups(ctx, groups);
  const out: Finding[] = [];
  for (const key of [...groups.keys()].sort()) {
    const g = groups.get(key) as Group;
    const records = [...g.records.values()].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
    const lead = records[0] as EvidenceRecord;
    const price = priceOf(g.fix, g.rows);
    const facts: Facts = {
      option: g.option,
      resources: g.rows,
      reach: g.reach,
      fix: g.fix,
      fix_month_usd: price.month_usd,
      fix_once_usd: price.once_usd,
      ...(g.check === CODES.lost ? { fix_now: g.fixNow } : {}),
    };
    out.push(
      emitVuln(V050, ctx, {
        check: g.check,
        title: TITLE_OF[g.check],
        record: lead,
        severity: severityOf(g),
        conditionKeys: [g.check, `account:${g.account}`, `place:${g.place}`, `option:${g.option}`],
        facts,
        extra: [
          ...(g.inspectorStatus === undefined ? [] : [cite(g.inspectorStatus, ["material.state", "material.ec2"])]),
          ...records.slice(1, MAX_CITED - (g.inspectorStatus === undefined ? 0 : 1)).map((r) => cite(r, [])),
        ],
        internet: g.internet,
        sources: SOURCES,
      }),
    );
  }
  return out;
}

export const V050: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Vulnerability blind spots",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["info", "medium"],
  sources: [...SOURCES],
  needs: ["insp.status", "insp.coverage", "sw.image", "sw.package", "insp.filter", "sw.platform"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-28",
  fixtures: {
    positive: [
      "fixtures/rules/V-050/pos/inspector-off-and-unmanaged.json",
      "fixtures/rules/V-050/pos/registry-lost-and-suppressed.json",
    ],
    negative: ["fixtures/rules/V-050/neg/nothing-blind.json"],
    empty: ["fixtures/rules/V-050/empty/no-scanner-result.json", "fixtures/rules/V-050/empty/inspector-denied.json"],
  },
  evaluate(ctx) {
    const live = new Set(checkCoverage(V050, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    if (!inspectorAnswered(ctx)) live.delete(CODES.notEnabled);
    return judged(ctx, live);
  },
  // INSPECTOR_NOT_ENABLED is judged only where Inspector itself answered (read, or said it is off): a denied or failed
  // read cannot tell off from on.
  unwired: (ctx) => (inspectorAnswered(ctx) ? [] : [{ check: CODES.notEnabled, need: "insp.status" }]),
  // No blind-spot rows this run (no producer built the list): every check is unobserved, never "nothing is blind".
  unobserved: (ctx) =>
    CHECKS.filter((c) => c.id !== CODES.notEnabled).flatMap((c) =>
      ctx.vulns?.blind === undefined
        ? absentChecks(RULE_ID, [c])
        : sourceGaps(ctx, RULE_ID, c, SOURCES_OF[c.id as Code]),
    ),
  fingerprint(f): Sha256Hex {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
      String(f.facts.check),
      `account:${f.account}`,
      `place:${f.region ?? f.cluster ?? "?"}`,
      `option:${String(f.facts.option)}`,
    ]);
  },
};
