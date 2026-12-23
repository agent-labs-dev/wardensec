// The Proof Standard v1 as code, as /proof/standard publishes it: the one judgement the referee, the Warden Proof log and
// every verifier share. It reads a statement, the public headline a page shows beside it, and, for the referee, the
// run's own facts that never leave the estate. A statement alone cannot show its footholds, its teardown or when its
// start reached the log; those clauses are then listed as attested (resting on the estate-signed standard_check)
// rather than judged. Input may be hostile: nothing here throws. Type imports only, so the file runs unchanged in
// the browser and in the stand-alone verifier.

import type { Statement } from "./statement.js";

export const STANDARD_VERSION = "v1";
export const MIN_WARM_DAYS = 7;
export const MAX_VALIDITY_DAYS = 90;
export const KEEPERS_KNEW = "keepers knew a run was on";
export const REFERENCE_RUN_LABEL = "Reference run: synthetic estate, day-0 install";
/** The standard foothold classes, in order: workload, human, pipeline, leaked key. */
export const FOOTHOLD_CLASSES = ["F1", "F2", "F3", "F4"] as const;

export const STANDARD_CLAUSES = {
  1: "scope",
  2: "footholds",
  3: "catalogue",
  4: "Defend on",
  5: "integrity",
  6: "honest labels",
  7: "analysis in the headline",
  8: "assurance and warmth",
  9: "validity",
} as const;
export type Clause = keyof typeof STANDARD_CLAUSES;

/** Every reason a statement is not a Warden Proof, by clause; null-clause reasons concern the statement itself. */
export const STANDARD_FAILURES = [
  "not a v1 statement",
  "scope empty",
  "partial scope unlabelled",
  "partial scope share not shown",
  "foothold class missing",
  "foothold change not labelled",
  "a track did not run",
  "attacker not recorded",
  "attacker declines differ",
  "no chains ran",
  "catalogue not current",
  "Defend off",
  "no keepers",
  "containment not signed by the estate's keepers",
  "run not completed",
  "no start commitment",
  "start not logged before the first attack call",
  "external-access finding",
  "safety breach",
  "over the ceiling",
  "teardown not clean",
  "Lake hold not listed",
  "CloudTrail log-file validation off",
  "no AWS anchor",
  "human latency missing",
  "time to see not measured",
  "keepers-knew label missing",
  "analysis count missing",
  "analysis count differs",
  "plain Held with reach by analysis",
  "outcome word differs",
  "reference run",
  "no witness co-signature",
  "estate not warm",
  "no validity window",
  "validity over 90 days",
  "headline differs from the statement",
  "statement records not met",
  "standard_check disagrees",
] as const;
export type StandardFailure = (typeof STANDARD_FAILURES)[number];
export interface StandardFinding {
  readonly clause: Clause | null;
  readonly reason: StandardFailure;
}

export type FootholdClass = (typeof FOOTHOLD_CLASSES)[number];
export interface Foothold {
  readonly class: FootholdClass;
  readonly ran: boolean;
  /** A customer replacement of the proposed widest-reach source, or a removal; either prints with its reason. */
  readonly change: null | { readonly kind: "replaced" | "removed"; readonly reason: string };
}

/** What the run's referee holds and the statement does not carry. Instants are RFC 3339 UTC. */
export interface RunFacts {
  readonly footholds_in_estate: readonly FootholdClass[];
  readonly footholds: readonly Foothold[];
  readonly completed: boolean;
  /** When the log's receipt for this run's start commitment was issued. */
  readonly start_logged_at: string | null;
  readonly first_attack_call_at: string | null;
  readonly external_access_findings: number;
  readonly safety_breach: boolean;
  readonly spend_usd_cents: number;
  readonly teardown: {
    readonly tagged_left: number;
    readonly create_rows_left: number;
    readonly lake_pending_deletion: number;
  };
  readonly aws_anchor: "lake" | "trail" | null;
  readonly containment: { readonly acts: number; readonly signed_by_keepers: number };
}

/** A catalogue the release index accepts: the current release's or the one before it. */
export interface AcceptedCatalogue {
  readonly pack: string;
  readonly version: string;
  readonly sha256: string;
}

/** The headline every audience sees at every disclosure level, rendered from the statement by headlineOf, never typed. */
export interface Headline {
  readonly outcome: string | null;
  readonly label: string | null;
  readonly assurance: string;
  readonly goals: number | null;
  readonly reached: number | null;
  readonly kept_out_by_controls: number | null;
  readonly seen_and_stopped: number | null;
  readonly seen_not_stopped: number | null;
  readonly reachable_by_analysis: number | null;
  readonly median_to_see_s: number | null;
  readonly worst_to_see_s: number | null;
  readonly median_seen_to_signed_s: number | null;
  readonly median_signature_to_stop_s: number | null;
  readonly median_attack_start_to_stopped_s: number | null;
  readonly human_latency_note: typeof KEEPERS_KNEW;
  readonly accounts_in_scope: number | null;
  readonly accounts_in_org: number | null;
  readonly clusters_in_scope: number | null;
  readonly clusters_watched: number | null;
  readonly partial_scope: boolean;
  readonly issued: string;
  readonly expires: string;
}

export interface StandardInput {
  readonly statement: Statement;
  readonly headline?: Headline;
  readonly run?: RunFacts;
  readonly accepted_catalogues?: readonly AcceptedCatalogue[];
}

export type StandardVerdict =
  | { readonly ok: true; readonly standard: typeof STANDARD_VERSION; readonly attested: readonly Clause[] }
  | {
      readonly ok: false;
      readonly standard: typeof STANDARD_VERSION;
      readonly reason: StandardFailure;
      readonly clause: Clause | null;
      readonly failures: readonly StandardFinding[];
      readonly attested: readonly Clause[];
    };

type Obj = Readonly<Record<string, unknown>>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const at = (o: unknown, k: string): unknown => (isObj(o) && Object.hasOwn(o, k) ? o[k] : undefined);
const count = (v: unknown): number | undefined =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
/** A measured figure: a count, null for unmeasured, undefined when absent or malformed. */
const figure = (v: unknown): number | null | undefined => (v === null ? null : count(v));
const instant = (v: unknown): number | undefined => {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)) return undefined;
  const ms = Date.parse(v);
  return Number.isFinite(ms) ? ms : undefined;
};
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);

const LATENCY = ["median_seen_to_signed_s", "median_signature_to_stop_s", "median_attack_start_to_stopped_s"] as const;
const SECTIONS = ["cycle", "scope", "catalogue", "order", "estate", "result", "validity"] as const;
const DAY_MS = 24 * 60 * 60 * 1000;

const keptOut = (r: unknown): number | undefined => {
  const k = at(r, "kept_out_by_controls");
  if (!isObj(k)) return undefined;
  let n = 0;
  for (const v of Object.values(k)) {
    const c = count(v);
    if (c === undefined) return undefined;
    n += c;
  }
  return n;
};

/**
 * The outcome word, from the two the Standard defines: plain Held only when no tested goal was reached and analysis
 * found no path, else "Held in test · n reachable by analysis". A reached goal or a reference run has no outcome word;
 * the headline's counts say what happened.
 */
export function outcomeWord(st: Statement): string | null {
  if (at(st, "assurance") === "sample") return null;
  const r = at(st, "result");
  const reached = count(at(r, "reached"));
  const reach = count(at(r, "reachable_not_exercised"));
  if (reached !== 0 || reach === undefined) return null;
  return reach > 0 ? `Held in test · ${reach} reachable by analysis` : "Held";
}

/** The public headline, field for field from the statement. A missing or malformed number renders as null. */
export function headlineOf(st: Statement): Headline {
  const r = at(st, "result");
  const sc = at(st, "scope");
  const va = at(st, "validity");
  const n = (o: unknown, k: string): number | null => count(at(o, k)) ?? null;
  const f = (k: string): number | null => figure(at(r, k)) ?? null;
  const sample = at(st, "assurance") === "sample";
  return {
    outcome: outcomeWord(st),
    label: sample ? REFERENCE_RUN_LABEL : null,
    assurance: String(at(st, "assurance")),
    goals: n(r, "goals"),
    reached: n(r, "reached"),
    kept_out_by_controls: keptOut(r) ?? null,
    seen_and_stopped: n(r, "seen_and_stopped"),
    seen_not_stopped: n(r, "seen_not_stopped"),
    reachable_by_analysis: n(r, "reachable_not_exercised"),
    median_to_see_s: f("median_to_see_s"),
    worst_to_see_s: f("worst_to_see_s"),
    median_seen_to_signed_s: f("median_seen_to_signed_s"),
    median_signature_to_stop_s: f("median_signature_to_stop_s"),
    median_attack_start_to_stopped_s: f("median_attack_start_to_stopped_s"),
    human_latency_note: KEEPERS_KNEW,
    accounts_in_scope: n(sc, "accounts_in_scope"),
    accounts_in_org: n(sc, "accounts_in_org"),
    clusters_in_scope: n(sc, "clusters_in_scope"),
    clusters_watched: n(sc, "clusters_watched"),
    partial_scope: at(sc, "partial_scope") === true,
    issued: String(at(va, "issued")),
    expires: String(at(va, "expires")),
  };
}

/**
 * The not-tested lines (`<chain>: <reason>`) that say the attacker model did not do the chain: it declined or failed,
 * made no call, or left no record of it. The prefix is statement.ts's ATTACKER_REASON; this file takes no value
 * import, so it runs unchanged in the browser.
 */
export const ATTACKER_PREFIX = "attacker model ";
export const attackerLines = (notTested: readonly string[]): string[] =>
  notTested.filter((l) => /^[^:]{1,64}: /.test(l) && l.slice(l.indexOf(": ") + 2).startsWith(ATTACKER_PREFIX));

/** The line a foothold change prints among what was not tested, so the page shows it. */
export const footholdLabel = (f: Foothold): string =>
  f.change === null ? "" : `foothold ${f.change.kind}: ${f.change.reason}`;

type Out = (clause: Clause | null, reason: StandardFailure) => void;

function scope(st: Statement, out: Out): void {
  const sc = at(st, "scope");
  const inScope = count(at(sc, "accounts_in_scope"));
  const inOrg = count(at(sc, "accounts_in_org"));
  const clusters = count(at(sc, "clusters_in_scope"));
  const watched = count(at(sc, "clusters_watched"));
  const regions = at(sc, "regions");
  const counted = inOrg !== undefined && clusters !== undefined && watched !== undefined;
  if (!inScope || !counted || !Array.isArray(regions) || regions.length === 0) {
    out(1, "scope empty");
    return;
  }
  const partial = inScope < inOrg || clusters < watched;
  if (at(sc, "partial_scope") !== partial) out(1, "partial scope unlabelled");
}

function footholds(st: Statement, run: RunFacts, out: Out): void {
  const listed = new Set([
    ...strings(at(at(st, "result"), "not_tested")),
    ...strings(at(at(st, "catalogue"), "not_tested")),
  ]);
  const fs = Array.isArray(run.footholds) ? run.footholds : [];
  if (!fs.some((f) => f.ran === true)) out(2, "foothold class missing");
  for (const c of strings(run.footholds_in_estate)) {
    const mine = fs.filter((f) => f.class === c);
    if (mine.some((f) => f.ran === true || f.change?.kind === "removed")) continue;
    out(2, "foothold class missing");
  }
  for (const f of fs) {
    if (f.change === null) continue;
    const reason = typeof f.change?.reason === "string" ? f.change.reason.trim() : "";
    if (reason === "" || !listed.has(footholdLabel(f))) out(2, "foothold change not labelled");
  }
}

function catalogue(st: Statement, accepted: readonly AcceptedCatalogue[] | undefined, out: Out): void {
  const ca = at(st, "catalogue");
  const tracks = strings(at(ca, "tracks"));
  if (!tracks.includes("scripted") || !tracks.includes("free")) out(3, "a track did not run");
  if (!count(at(ca, "ran"))) out(3, "no chains ran");
  // The model that drove the free track is named, with every chain it declined: required whenever that track was
  // assigned, so a run whose model declined still says so, and the not-tested lines it left agree with the count.
  const declined = attackerLines(strings(at(ca, "not_tested")));
  const attacker = at(st, "attacker");
  if (!isObj(attacker)) {
    if (tracks.includes("free") || declined.length > 0) out(3, "attacker not recorded");
  } else if (count(at(attacker, "declined_chains")) !== declined.length) out(3, "attacker declines differ");
  if (accepted === undefined) return;
  const ok = accepted.some(
    (a) => a.pack === at(ca, "pack") && a.version === at(ca, "version") && a.sha256 === at(ca, "sha256"),
  );
  if (!ok) out(3, "catalogue not current");
}

function defend(st: Statement, run: RunFacts | undefined, out: Out): void {
  const es = at(st, "estate");
  if (at(es, "defend") !== true) out(4, "Defend off");
  if (!count(at(es, "keepers"))) out(4, "no keepers");
  if (run === undefined) return;
  const acts = count(run.containment?.acts);
  if (acts === undefined || count(run.containment?.signed_by_keepers) !== acts) {
    out(4, "containment not signed by the estate's keepers");
  }
}

function integrity(st: Statement, run: RunFacts | undefined, out: Out): void {
  if (strings(at(at(st, "cycle"), "start_commitments")).length === 0) out(5, "no start commitment");
  if (at(at(st, "estate"), "cloudtrail_validation") !== true) out(5, "CloudTrail log-file validation off");
  if (run === undefined) return;
  if (run.completed !== true) out(5, "run not completed");
  const logged = instant(run.start_logged_at);
  const first = instant(run.first_attack_call_at);
  if (logged === undefined || first === undefined || logged >= first) {
    out(5, "start not logged before the first attack call");
  }
  if (count(run.external_access_findings) !== 0) out(5, "external-access finding");
  if (run.safety_breach !== false) out(5, "safety breach");
  const spend = count(run.spend_usd_cents);
  const ceiling = count(at(at(st, "order"), "ceiling_usd_cents"));
  if (spend === undefined || ceiling === undefined || spend > ceiling) out(5, "over the ceiling");
  if (count(run.teardown?.tagged_left) !== 0 || count(run.teardown?.create_rows_left) !== 0) {
    out(5, "teardown not clean");
  }
  const held = count(run.teardown?.lake_pending_deletion);
  if (held === undefined || held !== count(at(at(st, "result"), "lake_pending_deletion"))) {
    out(5, "Lake hold not listed");
  }
  if (run.aws_anchor !== "lake" && run.aws_anchor !== "trail") out(5, "no AWS anchor");
}

function labels(st: Statement, out: Out): void {
  const r = at(st, "result");
  const stopped = count(at(r, "seen_and_stopped"));
  const seen = (stopped ?? 0) + (count(at(r, "seen_not_stopped")) ?? 0);
  for (const k of LATENCY) {
    const v = figure(at(r, k));
    if (v === undefined || (v === null && stopped !== 0)) out(6, "human latency missing");
  }
  if (seen > 0 && (figure(at(r, "median_to_see_s")) == null || figure(at(r, "worst_to_see_s")) == null)) {
    out(6, "time to see not measured");
  }
}

function analysis(st: Statement, out: Out): void {
  if (count(at(at(st, "result"), "reachable_not_exercised")) === undefined) out(7, "analysis count missing");
}

function assurance(st: Statement, out: Out): void {
  const a = at(st, "assurance");
  if (a === "sample") out(8, "reference run");
  // A statement has no field for a witness's own signature yet, so "witnessed" is only the publisher's word for itself:
  // refused until a witness co-signature, verified against a named witness key, is part of the statement.
  else if (a === "witnessed") out(8, "no witness co-signature");
  else if (a !== "self-run") out(null, "not a v1 statement");
  const warm = count(at(at(st, "estate"), "warm_days"));
  if (warm === undefined || warm < MIN_WARM_DAYS) out(8, "estate not warm");
}

function validity(st: Statement, out: Out): void {
  const va = at(st, "validity");
  const issued = instant(at(va, "issued"));
  const expires = instant(at(va, "expires"));
  if (issued === undefined || expires === undefined || expires <= issued) {
    out(9, "no validity window");
    return;
  }
  if (expires - issued > MAX_VALIDITY_DAYS * DAY_MS) out(9, "validity over 90 days");
}

const SCOPE_FIELDS = ["accounts_in_scope", "accounts_in_org", "clusters_in_scope", "clusters_watched", "partial_scope"];

/** The page's headline against the one the statement renders: every field, and nothing typed beside them. */
function headline(st: Statement, shown: unknown, out: Out): void {
  if (!isObj(shown)) {
    out(7, "analysis count missing");
    return;
  }
  const want = headlineOf(st) as unknown as Obj;
  const partial = at(at(st, "scope"), "partial_scope") === true;
  for (const k of Object.keys(shown)) if (!Object.hasOwn(want, k)) out(null, "headline differs from the statement");
  for (const [k, w] of Object.entries(want)) {
    const has = Object.hasOwn(shown, k);
    const v = shown[k];
    if (has && v === w) continue;
    if (k === "reachable_by_analysis")
      out(7, has && count(v) !== undefined ? "analysis count differs" : "analysis count missing");
    else if (k === "outcome")
      out(
        7,
        v === "Held" && (count(want.reachable_by_analysis) ?? 0) > 0
          ? "plain Held with reach by analysis"
          : "outcome word differs",
      );
    else if (k === "human_latency_note") out(6, "keepers-knew label missing");
    else if ((LATENCY as readonly string[]).includes(k))
      out(6, has ? "headline differs from the statement" : "human latency missing");
    else if (partial && SCOPE_FIELDS.includes(k)) out(1, "partial scope share not shown");
    else out(null, "headline differs from the statement");
  }
}

function findings(input: StandardInput): { failures: StandardFinding[]; attested: Clause[] } {
  const failures: StandardFinding[] = [];
  const out: Out = (clause, reason) => {
    if (!failures.some((f) => f.clause === clause && f.reason === reason)) failures.push({ clause, reason });
  };
  const st = input.statement;
  const attested: Clause[] = [];
  if (input.run === undefined) attested.push(2);
  if (input.accepted_catalogues === undefined) attested.push(3);
  if (input.run === undefined) attested.push(4, 5);
  if (
    !isObj(st) ||
    at(st, "schema") !== "wd.proof/1" ||
    at(st, "standard") !== STANDARD_VERSION ||
    !SECTIONS.every((s) => isObj(at(st, s)))
  ) {
    out(null, "not a v1 statement");
    return { failures, attested };
  }
  scope(st, out);
  if (input.run !== undefined) footholds(st, input.run, out);
  catalogue(st, input.accepted_catalogues, out);
  defend(st, input.run, out);
  integrity(st, input.run, out);
  labels(st, out);
  analysis(st, out);
  assurance(st, out);
  validity(st, out);
  if (Object.hasOwn(input, "headline")) headline(st, input.headline, out);
  return { failures, attested };
}

const rank = (f: StandardFinding): number => (f.reason === "reference run" ? -1 : (f.clause ?? 10));

/** Judges a statement against Standard v1. A statement that records "not met" never passes. */
export function judgeStandard(input: StandardInput): StandardVerdict {
  let failures: StandardFinding[];
  let attested: Clause[];
  try {
    ({ failures, attested } = findings(input));
  } catch {
    failures = [{ clause: null, reason: "not a v1 statement" }];
    attested = [];
  }
  if (failures.length === 0) {
    const claim = at(input.statement, "standard_check");
    if (claim !== "pass") {
      failures.push({
        clause: null,
        reason: attested.length === 0 ? "standard_check disagrees" : "statement records not met",
      });
    }
  }
  if (failures.length === 0) return { ok: true, standard: STANDARD_VERSION, attested };
  const sorted = [...failures].sort((a, b) => rank(a) - rank(b));
  const first = sorted[0] as StandardFinding;
  return {
    ok: false,
    standard: STANDARD_VERSION,
    reason: first.reason,
    clause: first.clause,
    failures: sorted,
    attested,
  };
}

/** What the referee writes into standard_check: the judgement of the facts, whatever the draft records. */
export function standardCheck(input: StandardInput): "pass" | "not met" {
  const draft = { ...(input.statement as unknown as Obj), standard_check: "pass" } as unknown as Statement;
  return judgeStandard({ ...input, statement: draft }).ok ? "pass" : "not met";
}
