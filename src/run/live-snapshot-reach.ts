import { type Case as ConsoleCase, type Sentence, say } from "../console/model/cases.js";
import {
  isReachTestWord,
  noEvaluation,
  noStoredCounts,
  reachFailureWords,
  reachNotComputed,
  reachTest,
} from "../console/model/reach-test.js";
import type { BlastGap } from "../intel/blast.js";
import type { Case } from "../intel/casefile.js";
import type { EvidenceStore } from "../intel/store.js";
import { Handle } from "../model/primitives.js";
import { verifiedReadCalls } from "../model/read-calls.js";
import type { HandleTable } from "../normalise/handles.js";
import { estateName } from "./case-names.js";
import { caseReachOrder, mergeReachJewels, mergeReachTests } from "./reach-merge.js";

type Expand = Pick<HandleTable, "expand">;

export const unionBy = <T>(was: readonly T[], next: readonly T[], key: (x: T) => string, max: number): T[] => {
  const have = new Set(was.map(key));
  return [...was, ...next.filter((x) => !have.has(key(x)))].slice(0, max);
};

export const caseReach = (was: ConsoleCase, next: ConsoleCase) => reachOf(...caseReachOrder(was, next));
/** What the actors reach, from both reads: every jewel (this run's entry first), and complete only if both were. */
export function reachOf(
  was: ConsoleCase["blast_radius"],
  next: ConsoleCase["blast_radius"],
): ConsoleCase["blast_radius"] {
  const text = JSON.stringify;
  const observedIds = [...new Set([...(was.observed_ids ?? []), ...(next.observed_ids ?? [])])];
  const principalIds = [...new Set([...(was.principal_ids ?? []), ...(next.principal_ids ?? [])])];
  const observedCount = Math.max(was.observed_count ?? 0, next.observed_count ?? 0, observedIds.length);
  const allJewels = mergeReachJewels(was, next);
  const visible = allJewels.slice(0, 20);
  const jewels = visible.map((j) => j.row);
  const shown = new Set(visible.map((j) => j.id));
  const hidden = [
    ...new Set([
      ...(was.hidden_ids ?? []),
      ...(next.hidden_ids ?? []),
      ...allJewels.slice(20).flatMap((j) => (j.id ? [j.id] : [])),
    ]),
  ].filter((id) => !shown.has(id));
  const priorGap = say`Earlier records did not identify every item left out of the reach list.`;
  const uncounted =
    (allJewels.length > 20 && allJewels.some((j) => j.id === null)) ||
    [was, next].some(
      (r) =>
        (r.hidden_count ?? 0) > (r.hidden_ids?.length ?? 0) || r.missing.some((gap) => text(gap) === text(priorGap)),
    );
  const evaluation = mergeReachTests(was, next);
  const tested = evaluation.tested_count;
  const gaps = unionBy(was.missing, next.missing, text, was.missing.length + next.missing.length);
  const result = reachTest({ ...next, tested_count: tested, missing: gaps });
  const reason =
    result.state === "unread"
      ? reachFailureWords(result.reason)
      : result.state === "not_tested" && result.reason === "no_evaluation"
        ? noEvaluation
        : result.state === "not_tested" && gaps.some((gap) => gap[0] === noStoredCounts)
          ? noStoredCounts
          : undefined;
  const missing = gaps.filter(
    (gap) =>
      gap.length !== 1 ||
      (!isReachTestWord(gap[0]) &&
        (gap[0] !== reachNotComputed ||
          [was, next].every((r) => r.missing.some((line) => line[0] === reachNotComputed)))),
  );

  return {
    ...(observedIds.length && { observed_ids: observedIds }),
    ...(principalIds.length && { principal_ids: principalIds }),
    ...(observedCount > 0 ? { observed_count: observedCount } : {}),
    ...evaluation,
    ...(visible.length && (next.jewel_ids || was.jewel_ids) ? { jewel_ids: visible.map((j) => j.id) } : {}),
    ...(hidden.length ? { hidden_ids: hidden } : {}),
    hidden_count: !uncounted && hidden.length > 0 ? hidden.length : (next.hidden_count ?? was.hidden_count),
    basis: next.jewels.length > 0 ? next.basis : was.basis,
    jewels,
    principals_reachable: Math.max(was.principals_reachable, next.principals_reachable, principalIds.length),
    complete: !uncounted && was.complete && next.complete,
    missing: unionBy([...(reason ? [[reason] as Sentence] : []), ...(uncounted ? [priorGap] : [])], missing, text, 12),
  };
}

// ---- blast radius ----

const GAP_WORDS: Readonly<Record<BlastGap, Sentence>> = Object.freeze({
  resource_policies_not_evaluated: say`Resource policies (key, bucket and trust policies) were not evaluated.`,
  cross_account_jewels: say`Jewels in other accounts are reachable only through resource policies, which were not read.`,
  too_many_jewels: say`More jewels than one check covers: some were not asked about.`,
  too_many_principals: say`More principals than one case checks: some were not asked about.`,
  principal_not_simulable: say`An actor is not a role or user the simulator can evaluate.`,
  simulator_unavailable: say`AWS's policy simulator did not answer for an actor.`,
  not_in_sweep_yet: say`An actor is not in the daily simulator sweep yet.`,
  missing_context: say`Some answers depend on request context the simulator was not given.`,
});

/** A jewel row's own evidence beyond how it is reached: for a bucket, what the trails' selectors prove for it. */
type JewelReads = (
  arn: string,
  name: { estate: string },
  handle: string,
) => { says: Sentence; evidence: string[] } | null;

export function blastViewOf(c: Case, handles: Expand, reads?: JewelReads): ConsoleCase["blast_radius"] {
  const r = c.blast_radius;
  if (r === null) {
    return {
      basis: "tier_only",
      jewels: [],
      principals_reachable: 0,
      complete: false,
      missing: [[reachNotComputed]],
    };
  }
  return {
    basis: r.basis,
    jewels: r.jewels.map((j) => {
      const jewel = estateName(handles, j.jewel);
      const how: Sentence =
        "sim" in j.how
          ? say`AWS's policy simulator says an actor may (${j.how.sim}).`
          : "path" in j.how
            ? say`A proven access path reaches it.`
            : say`Estimated from an actor's privilege tier, not checked.`;
      const text = handles.expand(j.jewel as never)?.text;
      const own = text === undefined || reads === undefined ? null : reads(String(text), jewel, j.jewel);
      return {
        jewel,
        class: j.class,
        how: own === null ? how : [...how, " ", ...own.says],
        certainty: j.certainty,
        since: c.updated_at,
        evidence: own?.evidence ?? [],
      };
    }),
    principals_reachable: r.principals_reachable,
    complete: r.complete,
    missing: r.missing.slice(0, 12).map((g) => GAP_WORDS[g]),
  };
}

export function objectReadsChecked(
  c: Pick<Case, "opened_at" | "updated_at" | "findings" | "actors" | "timeline" | "still_exposed" | "blast_radius">,
  store: EvidenceStore,
): boolean {
  const accounts = new Set<string>();
  for (const id of c.findings) {
    const finding = store.findings.get(id);
    if (!finding) return false;
    accounts.add(finding.account);
  }
  for (const ref of [
    ...c.actors.flatMap((a) => a.evidence),
    ...c.timeline.flatMap((t) => t.cites),
    ...c.still_exposed.flatMap((x) => x.cites),
  ]) {
    const row = store.events.get(ref)?.account ?? store.evidence.get(ref)?.source.account;
    if (!row) return false;
    accounts.add(row);
  }
  // The actor and a cross-account caller need not own the resource. Resolve only
  // unambiguous inventory identities, never an event's recipient or a display name.
  for (const jewel of c.blast_radius?.jewels ?? []) {
    if (jewel.class !== "data") continue;
    const handle = Handle.safeParse(jewel.jewel).data;
    const identity = handle === undefined ? undefined : store.handles.get(handle);
    if (identity === undefined) return false;
    let owner: string | undefined;
    for (const ref of store.byResource.get(identity) ?? []) {
      const record = store.evidence.get(ref);
      if (!record || record.resource.handle !== handle) continue;
      if (owner !== undefined && owner !== record.source.account) return false;
      owner = record.source.account;
    }
    if (owner === undefined) return false;
    accounts.add(owner);
  }
  const coverage = store.coverage;
  if (!accounts.size || !coverage.event_reads) return false;
  const regions = Object.fromEntries([...accounts].map((a) => [a, coverage.regions_by_account[a] ?? []]));
  const from = Math.min(
    Date.parse(c.opened_at),
    ...c.actors.map((a) => Date.parse(a.first_seen)),
    ...c.timeline.map((t) => Date.parse(t.at)),
  );
  const to = Math.max(
    Date.parse(c.updated_at),
    ...c.actors.map((a) => Date.parse(a.last_seen)),
    ...c.timeline.map((t) => Date.parse(t.at)),
  );
  return (
    from <= to &&
    verifiedReadCalls(coverage.event_reads, coverage.receipts, regions, { from, to }).includes("object_data")
  );
}
