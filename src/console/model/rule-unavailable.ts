import type { DashboardInput } from "../../render/dashboard-types.js";
import { collectorForNeed } from "../../rules/ctx.js";
import type { RuleNeed } from "../../rules/types.js";
import { RULE_UNAVAILABLE_WORDS as W } from "../words/rules.js";
import { type GapAction, gapActionFor, plannedSkip } from "../words/run-gaps.js";
import { reasonWords, sourceWords } from "../words/unread.js";

// Why a rule could not run, as one cause and one next step: the input it is missing, why that input is missing, and
// the switch that supplies it, or that no setting can on this hosting. The Rules list, the rule's page and its How to
// fix all read this one cause, so no page names a different reason or none.

export interface UnavailableCause {
  /** The missing input, in the words a buyer knows it by. */
  readonly input: string;
  /** Why it is missing on this install. */
  readonly why: string;
  /** The switch or page that supplies it; for a hosting limit, the words that no setting can. */
  readonly next: GapAction;
  /** No setting supplies the input on this hosting. */
  readonly hosting: boolean;
}

export interface SkippedCheck {
  readonly id: string;
  readonly missing: readonly string[];
}

export interface UnavailableRow {
  readonly id: string;
  readonly source: string;
  readonly collectors: readonly string[];
  /** The rule's declared checks and what each needs. */
  readonly checks?: readonly { readonly id: string; readonly needs: readonly string[] }[];
  /** The newest run's result: its id and the checks it skipped, with the inputs each was missing. */
  readonly last?: {
    readonly run_id?: string | null;
    readonly skippedChecks?: readonly SkippedCheck[];
  } | null;
}

// Inputs no collector reads: each names its own cause and step, never a collector of the rule's.
const NON_COLLECTOR: Readonly<Record<string, Omit<UnavailableCause, "hosting">>> = {
  "advisory knowledge": { input: W.advisory_input, why: W.advisory_why, next: W.advisory_next },
};

// The inputs the blocked checks needed: what the run recorded each skipped check as missing, else the skipped checks'
// declared needs.
function blockedNeeds(row: UnavailableRow): readonly string[] {
  const skipped = row.last?.skippedChecks ?? [];
  return [
    ...new Set(
      skipped.flatMap((c) =>
        c.missing.length > 0 ? c.missing : (row.checks?.find((k) => k.id === c.id)?.needs ?? []),
      ),
    ),
  ];
}

const collectorOf = (need: string): string | undefined => collectorForNeed(need as RuleNeed) ?? undefined;

// The collector that reads inside a Kubernetes cluster: an ECS-hosted install runs no reader there.
const IN_CLUSTER: ReadonlySet<string> = new Set(["k8s"]);

// Canonical collector receipts carry uppercase status (FAILED, PARTIAL, SKIPPED, NOT_ENABLED, ...).
// Digest places per-operation read observations (lowercase: unread, stale, absent) ahead of them; prefer
// canonical collector receipts so a raw operation error (e.g. UnauthorizedOperation) never masks AccessDenied.
const isCanonicalReceipt = (r: { readonly status: string }): boolean => /^[A-Z][A-Z0-9_]*$/.test(r.status);

// A failed read first, then a scope left out by settings or by this kind of run: the first is what to fix.
function firstToFix<T extends { readonly status: string; readonly reason?: string | undefined }>(
  gaps: readonly T[],
): T | undefined {
  const canonical = gaps.filter(isCanonicalReceipt);
  return canonical.find((g) => !plannedSkip(g)) ?? canonical[0];
}

function fromRead(r: {
  readonly collector: string;
  readonly account: string;
  readonly region?: string | undefined;
  readonly cluster?: string | undefined;
  readonly status: string;
  readonly reason?: string | undefined;
}): UnavailableCause {
  return {
    input: sourceWords(r.collector),
    why: reasonWords(r),
    next: gapActionFor(r.reason, { collector: r.collector, cluster: r.cluster, region: r.region }),
    hosting: false,
  };
}

export function unavailableCause(row: UnavailableRow, board: DashboardInput | null, ecs: boolean): UnavailableCause {
  if (row.id === "LR-10") return { input: W.recon_input, why: W.recon_why, next: W.recon_next, hosting: false };
  if (row.source === "lane")
    return { input: W.lane_input, why: W.lane_why, next: gapActionFor("NotForwarded"), hosting: false };
  const needs = blockedNeeds(row);
  const own = needs.flatMap((n) => NON_COLLECTOR[n] ?? []);
  if (own[0] !== undefined) return { ...own[0], hosting: false };
  const recorded = needs.flatMap((n) => collectorOf(n) ?? []);
  const collectors = recorded.length > 0 ? [...new Set(recorded)] : row.collectors;
  const inCluster = collectors.find((c) => IN_CLUSTER.has(c));
  if (ecs && inCluster !== undefined)
    return { input: sourceWords(inCluster), why: W.ecs_why, next: { text: W.not_possible }, hosting: true };
  // The run's own receipts for each input it recorded missing, at their own scopes: a check skips only when no read
  // of its input answered anywhere, so each of these is a read that blocked it. Only the board of that same run holds
  // them; a later or earlier board's receipts say nothing about this run.
  const sameRun = board !== null && row.last?.run_id != null && board.run.run_id === row.last.run_id;
  const reads = sameRun
    ? needs.flatMap((need) => {
        const collector = collectorOf(need);
        return board.coverage.receipts.filter((r) => r.collector === collector && r.status !== "OK");
      })
    : [];
  const gap = firstToFix(reads);
  if (gap !== undefined) return fromRead(gap);
  const first = collectors[0];
  return {
    input: first === undefined ? W.inputs : sourceWords(first),
    why: W.no_read,
    next: gapActionFor(undefined),
    hosting: false,
  };
}
