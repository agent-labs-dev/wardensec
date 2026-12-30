import { aboutDecoy, DECOY, saysDecoy, TOUCHED_DECOY } from "../../model/decoy-words.js";
import type { Case, LiveSnapshot } from "./cases.js";

// A case about a decoy that an older release stored: its lines can name the decoy, and the record stays until a scan
// writes it again.

type View = Pick<Case, "evidence" | "evidence_review">;

const escaped = (name: string): string => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** A stored view with every one of these names, whole or as a part of a longer one, told as a decoy. */
export function withoutNames<T>(view: T, names: ReadonlyMap<string, string>): T {
  const list = [...names].filter(([name]) => name !== "");
  if (list.length === 0) return view;
  const known = list.map(
    ([name, words]) => [new RegExp(`(?<![A-Za-z0-9_+=.@-])${escaped(name)}(?![A-Za-z0-9_+=.@-])`), words] as const,
  );
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk);
    if (v === null || typeof v !== "object") return v;
    return Object.fromEntries(
      Object.entries(v).map(([k, x]) => [
        k,
        k === "estate" && typeof x === "string" ? (known.find(([name]) => name.test(x))?.[1] ?? x) : walk(x),
      ]),
    );
  };
  return walk(view) as T;
}

/** As withoutNames, for a case. A changed record does not match the digest that its list was sealed with. */
export function caseWithoutNames<T extends View>(view: T, names: ReadonlyMap<string, string>): T {
  const out = withoutNames(view, names);
  return JSON.stringify(out.evidence) === JSON.stringify(view.evidence) ? out : { ...out, evidence_review: undefined };
}

/**
 * By finding, whether the caller it names may be shown: true for one that is not about a decoy, or whose saved calls
 * prove that the caller had none. A finding that is not here was not read.
 */
export type KnownCallers = ReadonlyMap<string, boolean>;

/** Whether an older release stored this case about a decoy. This release writes "decoy" in the place of the name. */
export function speaksOfDecoy(c: Case, known: KnownCallers): boolean {
  const lead = typeof c.headline[0] === "string" ? c.headline[0] : "";
  const worst = c.severity.finding;
  const speaks =
    saysDecoy(lead) ||
    (worst != null && aboutDecoy({ rule_id: worst.rule })) ||
    c.findings.some((id) => known.get(id) === false);
  return speaks && !JSON.stringify([c.headline, c.timeline, c.actors]).includes(DECOY);
}

/** The names that a stored case must not show: its callers, unless every finding of it proves them no decoy. */
function storedNames(c: Case, known: KnownCallers): ReadonlyMap<string, string> {
  if (!speaksOfDecoy(c, known) || c.findings.every((id) => known.get(id) === true)) return new Map();
  const names = [
    ...c.headline.flatMap((p) => (typeof p === "string" ? [] : [p.estate])),
    // What a caller made in the case is no decoy.
    ...c.actors.flatMap((a) => (a.role_in_case === "child" ? [] : [a.value.estate])),
  ];
  // A session is shown as role/session, and the role alone tells as much.
  return new Map(names.flatMap((n) => [n, n.split("/")[0] as string]).map((n) => [n, TOUCHED_DECOY]));
}

/** The snapshot as every page may read it: each case, its row under Needs you and its previews without a decoy's name. */
export function withoutStoredDecoys(s: LiveSnapshot, known: KnownCallers = new Map()): LiveSnapshot {
  const names = new Map([...s.cases, ...(s.advisory_cases ?? [])].map((c) => [c.case_id, storedNames(c, known)]));
  if ([...names.values()].every((m) => m.size === 0)) return s;
  const of = (id: string | null | undefined) => names.get(id ?? "") ?? new Map<string, string>();
  return {
    ...s,
    cases: s.cases.map((c) => caseWithoutNames(c, of(c.case_id))),
    ...(s.advisory_cases && { advisory_cases: s.advisory_cases.map((c) => caseWithoutNames(c, of(c.case_id))) }),
    ...(s.previews && { previews: s.previews.map((p) => withoutNames(p, of(p.case_id))) }),
    needs_you: s.needs_you.map((n) => withoutNames(n, of(n.case_id))),
  };
}
