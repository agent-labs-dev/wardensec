import type { BlastRadius, Case } from "../console/model/cases.js";
import { kindOfArn } from "../intel/jewel-actions.js";
import { sha256Hex } from "../model/primitives.js";

interface ReachJewel {
  readonly row: BlastRadius["jewels"][number];
  id: string | null;
}

function indexedJewels(radius: BlastRadius): ReachJewel[] {
  const seen = new Set<string>();
  return radius.jewels.flatMap((row, i) => {
    const id = radius.jewel_ids?.[i] ?? (kindOfArn(row.jewel.estate) ? sha256Hex(row.jewel.estate) : null);
    if (id !== null) {
      if (seen.has(id)) return [];
      seen.add(id);
    }
    return [{ row, id }];
  });
}

function sameResource(a: ReachJewel, b: ReachJewel): boolean {
  return a.row.class === b.row.class && a.row.jewel.estate === b.row.jewel.estate;
}

export function mergeReachJewels(was: BlastRadius, next: BlastRadius): ReachJewel[] {
  const fresh = indexedJewels(next);
  const previous = indexedJewels(was);
  const unmatched = new Set(fresh);
  const legacy = previous.filter((old) => {
    let match = [...unmatched].find((row) =>
      old.id === null ? row.id === null && sameResource(row, old) : old.id === row.id,
    );
    if (!match) {
      const candidates = fresh.filter((row) => sameResource(row, old));
      if (candidates.length === 1 && previous.filter((row) => sameResource(row, old)).length === 1) {
        const candidate = candidates[0];
        if (candidate && unmatched.has(candidate) && (candidate.id === null || old.id === null)) match = candidate;
      }
    }
    if (!match) return true;
    match.id ??= old.id;
    unmatched.delete(match);
    return false;
  });
  return [...fresh, ...legacy];
}

export function caseReachOrder(was: Case, next: Case): [BlastRadius, BlastRadius] {
  return Date.parse(was.updated_at) > Date.parse(next.updated_at)
    ? [next.blast_radius, was.blast_radius]
    : [was.blast_radius, next.blast_radius];
}

export function mergeReachTests(
  was: BlastRadius,
  next: BlastRadius,
): Pick<BlastRadius, "tested_count" | "denied_count" | "evaluations"> {
  const oldAnswers = Object.values(was.evaluations ?? {});
  const newAnswers = Object.values(next.evaluations ?? {});
  const explicit = next.tested_count !== undefined || next.denied_count !== undefined;
  // An aggregate that contradicts the saved answers cannot identify which pair changed.
  const contradicted = [
    [next.tested_count, was.tested_count ?? (oldAnswers.length || undefined)],
    [
      next.denied_count,
      was.denied_count ?? (oldAnswers.length ? oldAnswers.filter((allowed) => !allowed).length : undefined),
    ],
  ].some(([fresh, prior]) => fresh !== undefined && fresh !== prior);
  const coversNext =
    (next.tested_count === undefined || next.tested_count === newAnswers.length) &&
    (next.denied_count === undefined || next.denied_count === newAnswers.filter((allowed) => !allowed).length);
  const denialsUnknown = next.denied_count === undefined && next.tested_count !== undefined && !coversNext;
  const evaluations =
    denialsUnknown || (explicit && contradicted && (!newAnswers.length || !coversNext))
      ? next.evaluations
      : { ...was.evaluations, ...next.evaluations };
  const answers = Object.values(evaluations ?? {});
  const evaluated =
    answers.length > 0 && coversNext && answers.length >= Math.max(was.tested_count ?? 0, next.tested_count ?? 0);
  const tested = evaluated ? answers.length : explicit ? next.tested_count : was.tested_count;
  const denied = denialsUnknown
    ? undefined
    : evaluated
      ? answers.filter((allowed) => !allowed).length
      : explicit
        ? next.denied_count
        : was.denied_count;
  return {
    ...(tested === undefined ? {} : { tested_count: tested }),
    ...(denied === undefined ? {} : { denied_count: denied }),
    ...(answers.length ? { evaluations } : {}),
  };
}
