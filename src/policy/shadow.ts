// Shadow mode and the precision ledger (DESIGN SHADOW): a rule new to this install runs, is stored and is shown as
// "would have fired", and posts nothing until it has run for `rules.shadow_days` with the marks against it on the right
// side of `rules.precision_bar`. The marks are the operator's own decisions — a suppression whose reason is
// false_positive is a false mark, any other reason is a review that stood — read over the last REVIEW_WINDOW_DAYS from
// git's suppressions and the console's ledger, active and expired alike (a mark is a fact about the rule, not about the
// entry's lifetime). Rows nobody reviewed are not evidence either way. A meta rule (coverage and self-integrity) is
// never shadowed: silence about a failed read is the one thing this product must never buy.
//
// The engine measures; it never demotes (.1). Taking a posting rule out of the channel is quieting detection, and only
// a keeper's signed decision may do that. A posting rule whose measured precision is under the bar stays live and is
// named: RULE_PRECISION_LOW (precisionSignals) and one proposal row carrying the rule id and the measured precision,
// nothing else (precisionProposals). A rule an earlier release demoted returns to live.
import type { AccountId, Finding, IsoDateTime, Suppression, SuppressionReason } from "../model/index.js";
import type { RuleStatusRecord } from "../model/manifest.js";
import type { SelfSignal } from "../rules/types.js";

export const REVIEW_WINDOW_DAYS = 30;
const DAY_MS = 86_400_000;

export interface ReviewMark {
  rule_id: string;
  reason: SuppressionReason;
  created: IsoDateTime;
}

// Every review an operator recorded inside the window, by rule: suppressions by their `created`.
export function reviewMarks(suppressions: readonly Suppression[], now: IsoDateTime): ReviewMark[] {
  const nowMs = Date.parse(now);
  const floor = nowMs - REVIEW_WINDOW_DAYS * DAY_MS;
  const inWindow = (created: string): boolean => {
    const t = Date.parse(created);
    return Number.isFinite(t) && t >= floor && t <= nowMs;
  };
  const out: ReviewMark[] = [];
  for (const s of suppressions) {
    if (inWindow(s.created)) out.push({ rule_id: s.rule_id, reason: s.reason, created: s.created });
  }
  return out;
}

export interface RuleStatusPolicy {
  shadow_days: number;
  precision_bar: number;
  min_reviews: number;
  overrides: Readonly<Record<string, "live" | "shadow">>;
}

export interface RuleStatusInput {
  previous: Readonly<Record<string, RuleStatusRecord>> | undefined;
  bootstrap: boolean;
  // Rules this install remembers running (run/analyse.ts rulesSeen); null on a bootstrap.
  rulesSeen: ReadonlySet<string> | null;
  // This build's vendor rules, and those the rule pack this install ran under before this run already shipped (null:
  // nothing here ran before). A vendor rule is new to the install only when that pack lacked it.
  catalogue?: {
    readonly ids: ReadonlySet<string>;
    readonly ranUnder: ReadonlySet<string> | null;
    // The first pack's rules: every install started at that pack or later, so none of them was ever new to one.
    readonly first?: ReadonlySet<string>;
  };
  // A change check's run: the full run's chain's records, which this chain follows so that both chains agree.
  peer?: Readonly<Record<string, RuleStatusRecord>>;
  evaluated: readonly string[];
  // Rules that can never be shadowed (meta).
  exempt: ReadonlySet<string>;
  marks: readonly ReviewMark[];
  policy: RuleStatusPolicy;
  now: IsoDateTime;
}

export interface RuleStatusOutput {
  statuses: Record<string, RuleStatusRecord>;
  promoted: Set<string>;
  // Always empty: the engine never demotes. Kept so a row's `changed` keeps its shape.
  demoted: Set<string>;
  // Posting rules whose measured precision is under the bar: named, never demoted.
  low_precision: Set<string>;
}

function tally(
  marks: readonly ReviewMark[],
  rule: string,
  from: IsoDateTime,
): { reviewed: number; marked_false: number } {
  let reviewed = 0;
  let marked_false = 0;
  const floor = Date.parse(from);
  for (const m of marks) {
    if (m.rule_id !== rule || Date.parse(m.created) < floor) continue;
    reviewed += 1;
    if (m.reason === "false_positive") marked_false += 1;
  }
  return { reviewed, marked_false };
}

export function precisionOf(reviewed: number, marked_false: number): number | null {
  return reviewed > 0 ? (reviewed - marked_false) / reviewed : null;
}

// The status of every rule this run evaluated or the previous manifest remembered, and which ones changed today.
export function ruleStatuses(input: RuleStatusInput): RuleStatusOutput {
  const { policy, now } = input;
  const ranUnder = input.catalogue?.ranUnder ?? null;
  // A rule an upgrade brings enters shadow on the upgrade's first run, whether or not that run evaluates it.
  const arrived = ranUnder === null ? [] : [...(input.catalogue?.ids ?? [])].filter((id) => !ranUnder.has(id));
  const ids = new Set<string>([...input.evaluated, ...Object.keys(input.previous ?? {}), ...arrived]);
  const statuses: Record<string, RuleStatusRecord> = {};
  const promoted = new Set<string>();
  const demoted = new Set<string>();
  const lowPrecision = new Set<string>();
  for (const id of [...ids].sort()) {
    const prev = input.previous?.[id];
    const peer = input.peer?.[id];
    // Marks count from the day the ledger started measuring this rule here, never from before.
    const from = prev?.measured_from ?? prev?.since ?? now;
    let { reviewed, marked_false } = tally(input.marks, id, from);
    let precision = precisionOf(reviewed, marked_false);
    const measured = reviewed >= policy.min_reviews && precision !== null;
    const failing = measured && (precision as number) < policy.precision_bar;
    const override = input.exempt.has(id) ? "live" : policy.overrides[id];
    let status: RuleStatusRecord["status"];
    let because: RuleStatusRecord["because"];
    let since: IsoDateTime;
    let measuredFrom: IsoDateTime = from;
    if (override !== undefined) {
      status = override;
      because = input.exempt.has(id) ? "seen" : "policy";
      since = prev !== undefined && prev.status === status ? prev.since : now;
      // A pin newly applied, or changed, measures the rule afresh from today: the operator's decision stands over
      // whatever the ledger had counted. A pin that merely stays in place keeps its boundary.
      const fresh = prev === undefined || prev.because !== because || prev.status !== status;
      if (fresh && !input.exempt.has(id)) measuredFrom = now;
      // A pin to live on a rule that was in shadow is a promotion like any other: its standing rows are told.
      if (prev?.status === "shadow" && status === "live") promoted.add(id);
    } else if (prev !== undefined) {
      status = prev.status;
      because = prev.because;
      since = prev.since;
      const days = (Date.parse(now) - Date.parse(prev.since)) / DAY_MS;
      if (prev.status === "shadow" && prev.because === "demoted") {
        // An earlier release demoted it on its own measure, which nothing signed: it comes back today, measured
        // afresh, and is named if it is still under the bar.
        status = "live";
        because = "promoted";
        since = now;
        measuredFrom = now;
        promoted.add(id);
      } else if (
        prev.status === "shadow" &&
        prev.because === "introduced" &&
        input.catalogue?.first?.has(id) === true
      ) {
        // An earlier build shadowed it as new although it shipped in the first pack: it posts from today.
        status = "live";
        because = "seen";
        since = now;
        measuredFrom = now;
        promoted.add(id);
      } else if (prev.status === "shadow" && peer?.status === "shadow" && peer.because === "introduced") {
        // The full run's chain still holds it in shadow: this chain follows that chain's promotion, never its own.
      } else if (prev.status === "shadow") {
        // Promotion: the window elapsed and nothing reviewed was false, or enough was reviewed and it held.
        const clean = marked_false === 0 || (measured && (precision as number) >= policy.precision_bar);
        if (days >= policy.shadow_days && clean) {
          status = "live";
          because = "promoted";
          since = now;
          measuredFrom = now;
          promoted.add(id);
        }
      } else if (failing) {
        // Under the bar while posting: it keeps posting, and is named.
        lowPrecision.add(id);
      }
      if (status === "shadow" && peer?.status === "live") {
        // The full run's chain promoted it: this chain posts it from now too.
        status = "live";
        because = "promoted";
        since = now;
        measuredFrom = now;
        promoted.add(id);
      }
    } else if (peer !== undefined) {
      // Shadow is followed only as the full run's chain decided it for a rule new to the install.
      const shadowed = peer.status === "shadow" && peer.because === "introduced";
      status = shadowed ? "shadow" : "live";
      because = shadowed ? "introduced" : peer.because === "bootstrap" ? "bootstrap" : "seen";
      since = shadowed ? peer.since : now;
      measuredFrom = shadowed ? (peer.measured_from ?? peer.since) : now;
    } else if (ranUnder !== null && input.catalogue?.ids.has(id) === true) {
      // A vendor rule is judged against the pack the install ran under, never against which rules a run evaluated.
      const shipped = ranUnder.has(id);
      status = shipped ? "live" : "shadow";
      because = shipped ? (input.bootstrap ? "bootstrap" : "seen") : "introduced";
      since = now;
    } else if (input.bootstrap || input.rulesSeen === null) {
      status = "live";
      because = "bootstrap";
      since = now;
    } else if (input.rulesSeen.has(id)) {
      // Ran here before shadow mode existed: nothing to learn about it that the board has not already shown.
      status = "live";
      because = "seen";
      since = now;
    } else {
      status = "shadow";
      because = "introduced";
      since = now;
    }
    // A boundary moved today counts from today: the record, the board and the digest say what stands now.
    if (measuredFrom !== from) {
      ({ reviewed, marked_false } = tally(input.marks, id, measuredFrom));
      precision = precisionOf(reviewed, marked_false);
    }
    statuses[id] = {
      status,
      since,
      because,
      measured_from: measuredFrom,
      fired: 0,
      reviewed,
      marked_false,
      precision,
    };
  }
  return { statuses, promoted, demoted, low_precision: lowPrecision };
}

// One proposal row per rule under the bar: the rule and its measured precision, deterministic, with no words of its own
// and no quieting action (.1). The console renders it; a keeper decides.
export interface PrecisionProposal {
  readonly rule_id: string;
  readonly precision: number;
}

export function precisionProposals(out: RuleStatusOutput): PrecisionProposal[] {
  return [...out.low_precision].sort().flatMap((rule_id) => {
    const precision = out.statuses[rule_id]?.precision;
    return precision === null || precision === undefined ? [] : [{ rule_id, precision }];
  });
}

// The measure as it stands before this run's rules are evaluated: every rule the previous manifest held live, its marks
// counted from the day it was measured from. A rule under the bar is RULE_PRECISION_LOW, with its precision in
// permille and the counts behind it. Raised before detection so the finding is this run's.
export function precisionSignals(
  input: Pick<RuleStatusInput, "previous" | "exempt" | "marks" | "policy" | "now">,
  account: AccountId,
): SelfSignal[] {
  const out: SelfSignal[] = [];
  for (const [id, prev] of Object.entries(input.previous ?? {}).sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (input.exempt.has(id) || input.policy.overrides[id] !== undefined) continue;
    // A rule an earlier release demoted is live again from this run, measured afresh: nothing counted yet.
    if (prev.status !== "live") continue;
    const { reviewed, marked_false } = tally(input.marks, id, prev.measured_from ?? prev.since ?? input.now);
    const precision = precisionOf(reviewed, marked_false);
    if (reviewed < input.policy.min_reviews || precision === null || precision >= input.policy.precision_bar) continue;
    out.push({
      code: "RULE_PRECISION_LOW",
      account,
      subject: id,
      facts: { precision_permille: Math.floor(precision * 1000), reviewed, marked_false },
    });
  }
  return out;
}

const OPEN: ReadonlySet<Finding["state"]> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN", "BASELINE"]);

// A shadow rule's open rows become SHADOW (stated, stored, never an item); its RESOLVED rows are dropped, since
// nothing was ever told that could be fixed — and so are the RESOLVED rows of a rule promoted today, which were in
// shadow yesterday. A rule promoted today re-enters its standing rows as NEW: the day it starts posting is the day
// those rows are first told. Every status gets its `fired` count from the result.
export function applyShadow(
  findings: readonly Finding[],
  statuses: Record<string, RuleStatusRecord>,
  promoted: ReadonlySet<string>,
): Finding[] {
  const out: Finding[] = [];
  for (const f of findings) {
    const s = statuses[f.rule_id];
    if (s === undefined) {
      out.push(f);
      continue;
    }
    if (s.status === "shadow") {
      if (f.state === "RESOLVED") continue;
      if (OPEN.has(f.state)) {
        const { change: _change, ...rest } = f;
        out.push({ ...rest, state: "SHADOW" });
        continue;
      }
      out.push(f);
      continue;
    }
    if (promoted.has(f.rule_id) && f.state === "RESOLVED") continue;
    if (promoted.has(f.rule_id) && (f.state === "PERSISTING" || f.state === "CHANGED" || f.state === "OPEN")) {
      const { change: _change, ...rest } = f;
      out.push({ ...rest, state: "NEW" });
      continue;
    }
    out.push(f);
  }
  for (const f of out) {
    const s = statuses[f.rule_id];
    if (s !== undefined && (f.state === "SHADOW" || OPEN.has(f.state))) s.fired += 1;
  }
  return out;
}

// One row per rule for the digest and the board: the manifest record plus what changed today.
export interface RuleStatusRow {
  rule_id: string;
  status: "shadow" | "live";
  since: IsoDateTime;
  because: RuleStatusRecord["because"];
  shadow_days: number;
  fired: number;
  reviewed: number;
  marked_false: number;
  precision: number | null;
  changed?: "promoted" | "demoted";
}

export function ruleStatusRows(out: RuleStatusOutput, shadowDays: number): RuleStatusRow[] {
  return Object.entries(out.statuses)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([rule_id, s]) => ({
      rule_id,
      status: s.status,
      since: s.since,
      because: s.because,
      shadow_days: shadowDays,
      fired: s.fired,
      reviewed: s.reviewed,
      marked_false: s.marked_false,
      precision: s.precision,
      ...(out.promoted.has(rule_id) ? { changed: "promoted" as const } : {}),
      ...(out.demoted.has(rule_id) ? { changed: "demoted" as const } : {}),
    }));
}
