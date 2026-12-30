import type { CheckOutcome } from "../../intel/claims.js";
import { evaluate, type FqRow } from "../../intel/fq/eval.js";
import { FQ_LIMITS, type Query } from "../../intel/fq/types.js";
import { isRefusal, validateQuery } from "../../intel/fq/validate.js";
import type { EvidenceStore } from "../../intel/store.js";
import type { EvidenceCitation } from "../../model/finding.js";
import { sha256Hex } from "../../model/primitives.js";
import { type FixAdvisory, type FixRange, pickFixVersion } from "../../vulns/fixversion.js";
import type { Ecosystem } from "../../vulns/purl.js";
import type { Band } from "../../vulns/rank.js";
import type { CaseBudgetView } from "../ceilings.js";
import { packageNameOk, type VulnFixSpec } from "../harden/fix-templates/vulns.js";

// The vulnerability investigations. Each day the highest Fix-now units get at most five INVESTIGATE looks, "is this
// workload showing signs of exploitation?", drawn from the budget slice of their own (ceilings.ts VULN_SLICE_USD),
// never the attack reserve.

export const VULN_INVESTIGATIONS_PER_DAY = 5;
export const SIGNS_WINDOW_DAYS = FQ_LIMITS.window_days;

export interface VulnUnitRef {
  // The unit's key (src/vulns/units.ts); only hashed here.
  readonly key: string;
  readonly band: Band;
  // The workload's resource handle (res-n) and, when it has one, the role's principal handle (user-n).
  readonly resource: string;
  readonly role?: string;
}

export interface VulnPick {
  readonly unit: VulnUnitRef;
  readonly case_id: string;
}

/** The pseudo-case id a unit's look is budgeted under: a hash of the unit's key, never its words. */
export function vulnCaseId(key: string): string {
  return `vuln/${sha256Hex(key).slice(0, 16)}`;
}

/**
 * The units to look at now: Fix-now only, in the order given (fixUnits' total order), at most five a day counting those
 * already looked at today.
 */
export function selectVulnInvestigations(input: {
  readonly units: readonly VulnUnitRef[];
  readonly attack: boolean;
  readonly done_today: number;
}): VulnPick[] {
  if (input.attack) return [];
  // A count that is not a number is no count: no looks, which bounds the spend rather than guessing.
  if (!Number.isFinite(input.done_today)) return [];
  const room = Math.max(0, VULN_INVESTIGATIONS_PER_DAY - Math.max(0, Math.floor(input.done_today)));
  return input.units
    .filter((u) => u.band === "fix_now")
    .slice(0, room)
    .map((unit) => ({ unit, case_id: vulnCaseId(unit.key) }));
}

/** The budget view of a look: its own slice, never a reserve share. */
export function vulnBudgetView(pick: VulnPick): CaseBudgetView {
  return { id: pick.case_id, status: "suspected", jewel_reach: false, still_growing: false, vuln_only: true };
}

export const CANNED_IDS = [
  "role_off_baseline",
  "new_egress_peers",
  "guardduty",
  "k8s_exec_attach",
  "principals_created",
] as const;
export type CannedId = (typeof CANNED_IDS)[number];

// Principals a workload's role may have created: users, roles, keys and console passwords.
const CREATION_CALLS = ["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"] as const;

export interface CannedQuery {
  readonly id: CannedId;
  readonly query: Query;
}

/** The questions for a unit. The role questions need a role; without one they are not asked and are counted. */
export function cannedQueries(subject: { readonly resource: string; readonly role?: string }): {
  asked: CannedQuery[];
  not_run: number;
} {
  const asked: CannedQuery[] = [];
  let notRun = 0;
  if (subject.role !== undefined) {
    asked.push({
      id: "role_off_baseline",
      query: { op: "findings", where: { subject: subject.role, rule: "V-017a" } },
    });
  } else notRun += 1;
  asked.push({
    id: "new_egress_peers",
    query: { op: "findings", where: { subject: subject.resource, rule: "V-017" } },
  });
  asked.push({ id: "guardduty", query: { op: "entity", ref: subject.resource } });
  asked.push({ id: "k8s_exec_attach", query: { op: "findings", where: { subject: subject.resource, rule: "V-029" } } });
  if (subject.role !== undefined) {
    asked.push({
      id: "principals_created",
      query: {
        op: "events",
        where: { actor: subject.role, event_name: [...CREATION_CALLS], read_only: false, failed: false },
        limit: FQ_LIMITS.rows_max,
      },
    });
  } else notRun += 1;
  return { asked, not_run: notRun };
}

export interface CheckedQuery {
  readonly id: CannedId;
  // Rows that are signs of use, after the question's own filter.
  readonly matched: number;
  readonly truncated: boolean;
  readonly absence_meaningful: boolean;
  // The collectors whose receipts did not settle clean for this question's scope.
  readonly unread: readonly string[];
}

function matchedOf(id: CannedId, rows: readonly FqRow[], store: EvidenceStore): number {
  switch (id) {
    case "guardduty":
      return rows.filter((r) => r.kind === "evidence" && store.evidence.get(r.eid)?.kind === "guardduty.finding")
        .length;
    case "k8s_exec_attach":
      return rows.filter((r) => {
        const facts = r.kind === "finding" ? store.findings.get(r.finding_id)?.facts : undefined;
        // The same check files a network path into a pod, where no command ran.
        return facts?.code === "EXEC_OR_ATTACH" && facts.subresource !== "portforward" && facts.subresource !== "proxy";
      }).length;
    default:
      return rows.length;
  }
}

/** Asks the canned questions of the run's store. A question the validator refuses is counted unread, never skipped. */
export function runCannedQueries(
  store: EvidenceStore,
  subject: { readonly resource: string; readonly role?: string },
): { checked: CheckedQuery[]; not_run: number } {
  const { asked, not_run } = cannedQueries(subject);
  const closure = [subject.resource, ...(subject.role === undefined ? [] : [subject.role])];
  const checked: CheckedQuery[] = [];
  for (const a of asked) {
    const v = validateQuery(a.query, { closure }, store);
    if (isRefusal(v)) {
      checked.push({ id: a.id, matched: 0, truncated: false, absence_meaningful: false, unread: [`query:${a.id}`] });
      continue;
    }
    const r = evaluate(v, store);
    const unread = r.coverage.sources
      .filter((s) => s.status !== "OK" || s.unobserved_scopes > 0 || s.names_not_drained > 0)
      .map((s) => s.collector as string);
    // An answer nothing vouches for cannot say "none": it counts as one source that could not be read.
    if (!r.coverage.absence_meaningful && unread.length === 0) unread.push(`query:${a.id}`);
    checked.push({
      id: a.id,
      matched: matchedOf(a.id, r.rows, store),
      truncated: r.truncated,
      absence_meaningful: r.coverage.absence_meaningful,
      unread,
    });
  }
  return { checked, not_run };
}

function count(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** The card's "checked for signs of use" sentence, from the questions' results and receipts alone. */
export function checkedSentence(checked: readonly CheckedQuery[], notRun = 0): string {
  const head = "Checked for signs of use";
  if (checked.length === 0) return `${head}: could not be checked`;
  const total = checked.reduce((n, c) => n + c.matched, 0);
  const parts: string[] = [
    total > 0
      ? `${count(total, "matching item", "matching items")} found in ${SIGNS_WINDOW_DAYS} days`
      : `no matching evidence in ${SIGNS_WINDOW_DAYS} days`,
  ];
  const unread = new Set(checked.flatMap((c) => c.unread));
  if (unread.size > 0) parts.push(`${count(unread.size, "source", "sources")} could not be read`);
  if (notRun > 0) parts.push(`${count(notRun, "check", "checks")} could not run`);
  return `${head}: ${parts.join("; ")}`;
}

export interface ConfirmedSigns {
  readonly case_ref: string;
  readonly cites: readonly EvidenceCitation[];
}

/**
 * A hypothesis counts only as the claim checker's confirmation: status confirmed, no defect, at least one citation the
 * engine accepted.
 */
export function confirmedSigns(outcome: CheckOutcome | undefined, caseId: string): ConfirmedSigns | null {
  if (outcome === undefined || outcome.status !== "confirmed" || outcome.defect || outcome.cites.length === 0)
    return null;
  if (!/^[0-9a-f]{64}$/.test(caseId)) return null;
  return { case_ref: `k/${caseId.slice(0, 12)}`, cites: outcome.cites };
}

export interface VulnCardChecks {
  readonly sentence: string;
  readonly signs: {
    readonly text: string;
    readonly case_ref: string;
    readonly cites: readonly EvidenceCitation[];
  } | null;
  // The evidence a Suspected case may be seeded from; the cases step still decides.
  readonly seed_links: readonly string[];
}

export function cardChecks(
  checked: readonly CheckedQuery[],
  notRun: number,
  hypothesis: ConfirmedSigns | null,
): VulnCardChecks {
  return {
    sentence: checkedSentence(checked, notRun),
    signs:
      hypothesis === null
        ? null
        : {
            text: `Signs of use found: see case ${hypothesis.case_ref}`,
            case_ref: hypothesis.case_ref,
            cites: hypothesis.cites,
          },
    seed_links: hypothesis === null ? [] : [...new Set(hypothesis.cites.map((c) => c.ref))].sort(),
  };
}

/** Adds the checks to a unit's card. */
export function attachChecks<T extends object>(
  unit: T,
  checks: VulnCardChecks,
): T & { readonly checks: VulnCardChecks } {
  const { sentence, signs, seed_links } = checks;
  return { ...unit, checks: Object.freeze({ sentence, signs, seed_links }) };
}

// ----: the fix a unit's matches name, and the check sentence as stored --------------------------------------

/** The part of an advisory the fix reads: its id and, per affected target, the ranges and fix sources. */
export interface FixAdvisoryClaims<Target> {
  readonly id: string;
  readonly affects: readonly {
    readonly target: Target;
    readonly ranges: readonly FixRange[];
    readonly fixed_sources: readonly string[];
    readonly fixed_published?: string | undefined;
  }[];
}

/** One affected match of a unit, with the advisory it cites and the package row it stands on (a package match). */
export interface FixMatchInput<Target = unknown> {
  readonly identity: string;
  readonly target: string;
  readonly installed?: string;
  /** The matcher's re-printing of the fixed version (engines and clusters, which no ecosystem comparator orders). */
  readonly fixed?: string;
  readonly resource: string;
  readonly advisory: FixAdvisoryClaims<Target> | undefined;
  readonly package?: { readonly ecosystem: Ecosystem; readonly name: string };
  /** The platform row's name ("rds/postgres"), for an engine match. */
  readonly platform?: string;
}

const RDS_ID = /:db:([A-Za-z][A-Za-z0-9-]{0,62})$/;

/**
 * The typed fix of one unit: a package moved to the version pickFixVersion picks from the advisories' own ranges and
 * fix sources, or an RDS engine moved to the version the matcher printed.
 */
export function fixSpecOf<Target>(
  kind: string,
  matches: readonly FixMatchInput<Target>[],
  now_ms: number,
  identityOf: (target: Target) => string,
): VulnFixSpec | null {
  const head = matches[0];
  if (head === undefined) return null;
  if ((kind === "package" || kind === "ami_package") && head.package !== undefined) {
    const { ecosystem, name } = head.package;
    if (!packageNameOk(ecosystem, name)) return null;
    const advisories: FixAdvisory[] = [];
    for (const m of matches) {
      for (const a of m.advisory?.affects ?? []) {
        if (identityOf(a.target) !== head.identity) continue;
        advisories.push({
          id: m.advisory?.id ?? "",
          ranges: a.ranges,
          fixed_sources: a.fixed_sources,
          ...(a.fixed_published === undefined ? {} : { fixed_published: a.fixed_published }),
        });
      }
    }
    const pick = pickFixVersion({
      ecosystem,
      ...(head.installed === undefined ? {} : { installed: head.installed }),
      advisories,
      now_ms,
    });
    if (!pick.found) return null;
    return { template: "vuln_upgrade_package", ecosystem, name, to: { ecosystem, version: pick.version } };
  }
  if (kind === "engine" && head.platform?.startsWith("rds/") === true) {
    const id = RDS_ID.exec(head.resource)?.[1];
    // Every match of the unit must name one fixed version: the upgrade's target is the highest of them.
    const fixed = matches.map((m) => m.fixed).filter((f): f is string => f !== undefined);
    if (id === undefined || fixed.length !== matches.length) return null;
    const to = [...fixed].sort((a, b) => compareDotted(a, b)).at(-1) as string;
    if (!/^[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}$/.test(to)) return null;
    return { template: "vuln_managed_upgrade", service: "rds", resource: id, to_version: to };
  }
  return null;
}

function compareDotted(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** A stored check sentence: only what checkedSentence writes (fixed words and digits), never anything else. */
export const CHECKED_SENTENCE =
  /^Checked for signs of use: (?:could not be checked|(?:no matching evidence|\d{1,7} matching items?(?: found)?) in \d{1,3} days(?:; \d{1,3} sources? could not be read)?(?:; \d{1,3} checks? could not run)?)$/;
