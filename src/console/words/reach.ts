import type { BlastRadius } from "../model/cases.js";
import { noEvaluation, type ReachTest, reachFailureWords } from "../model/reach-test.js";

// What a case's actors can reach, said one way on Now, Cases and the case page. A row that is not confirmed and
// whose sentence names nothing is an estimate: estimates fold into one counted line per kind.

type Row = BlastRadius["jewels"][number];
type Kind = Row["class"];

const KIND_WORDS: Readonly<Record<Kind, readonly [string, string]>> = {
  data: ["data store", "data stores"],
  signing_key: ["signing key", "signing keys"],
  audit_log: ["audit log", "audit logs"],
  admin_principal: ["administrator identity", "administrator identities"],
  funds: ["place that holds funds", "places that hold funds"],
  secret: ["secret", "secrets"],
};

// A display handle stands in for a name the run could not resolve; it tells a reader nothing.
const BARE_HANDLE = /^(?:(?:res|user|acct|tok|cred|sess|net|work)-[A-Za-z0-9]+|STR#[0-9]+)$/;

export interface ReachKind {
  readonly kind: Kind;
  readonly rows: readonly Row[];
  readonly named: readonly Row[];
}

export interface ReachSplit {
  readonly confirmed: readonly Row[];
  readonly estimated: number;
  readonly kinds: readonly ReachKind[];
}

export const isEstimate = (r: Row): boolean => r.certainty === "possible" && r.how.every((p) => typeof p === "string");

export function reachSplit(rows: readonly Row[]): ReachSplit {
  const confirmed = rows.filter((r) => !isEstimate(r));
  const byKind = new Map<Kind, Row[]>();
  for (const r of rows) if (isEstimate(r)) byKind.set(r.class, [...(byKind.get(r.class) ?? []), r]);
  const kinds = [...byKind].map(([kind, rs]) => ({
    kind,
    rows: rs,
    named: rs.filter((r) => !BARE_HANDLE.test(r.jewel.estate)),
  }));
  return { confirmed, estimated: rows.length - confirmed.length, kinds };
}

const countWords = (n: number, kind: Kind): string => `${n} ${KIND_WORDS[kind][n === 1 ? 0 : 1]}`;

function listWords(parts: readonly string[]): string {
  if (parts.length <= 1) return parts.join("");
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

export const REACH_WORDS = {
  empty_partial: "Nothing sensitive so far; Warden has not finished checking.",
  estimate: (kinds: readonly ReachKind[]): string =>
    `By the rights their policies grant, the actors in this case could reach ${listWords(kinds.map((k) => countWords(k.rows.length, k.kind)))}. This is an estimate, not a path Warden has confirmed.`,
  estimate_note: "These are estimates from the rights the actors' policies grant, not paths Warden has confirmed.",
  kind_line: (k: ReachKind): string => `Could reach ${countWords(k.rows.length, k.kind)}`,
  estimated_at: (clock: string): string => `Estimated at ${clock}`,
  path_estimated: (clock: string): string => `A path exists (estimated at ${clock})`,
  checked_at: (clock: string): string => `checked at ${clock}`,
  short: (kinds: readonly ReachKind[]): string =>
    `By estimate: ${listWords(kinds.map((k) => countWords(k.rows.length, k.kind)))}`,
  /** "+2 more, +16 by estimate": what the Cases list leaves for the case page. */
  more: (confirmedRest: number, estimated: number): string =>
    [confirmedRest > 0 ? `+${confirmedRest} more` : "", estimated > 0 ? `+${estimated} by estimate` : ""]
      .filter((x) => x !== "")
      .join(", "),
  by_estimate: (n: number, alone: boolean): string => (alone ? "by estimate" : `+ ${n} by estimate`),
  details_all: (n: number): string => `${n} ${n === 1 ? "thing" : "things"} in reach by estimate; none seen touched.`,
  details_more: (n: number): string => `${n} more by estimate.`,
  observed: (count: number | undefined, shown: number): string =>
    count === undefined
      ? `${shown > 0 ? `${shown} secrets shown with recorded reads · ` : ""}total secrets with recorded reads were not counted`
      : `${count} secrets with recorded reads`,
  not_counted: "Not counted",
  not_checked: "Reach not fully checked",
  principals_unknown: "Reachable users and roles not computed.",
  principals: (n: number): string => `${n} ${n === 1 ? "user or role" : "users and roles"} reachable.`,
  /** Every access test behind the reach, and what the list leaves out. */
  tests: (result: ReachTest): string => {
    if (result.state === "unread") return reachFailureWords(result.reason);
    const summary =
      result.state === "tested"
        ? `Principal-resource pairs tested: ${result.tested}; ${
            result.denied === undefined
              ? "allowed and denied pairs were not counted"
              : result.denied > result.tested
                ? `Recorded denials: ${result.denied}. The allowed count was not recorded`
                : `${result.tested - result.denied} allowed or possibly allowed, ${result.denied} denied`
          }.`
        : result.reason === "no_evaluation"
          ? noEvaluation
          : "No access test was recorded for this case.";
    return (
      summary +
      (result.hidden === undefined
        ? " Items left off the list were not counted."
        : ` ${result.hidden} more in reach not shown here.`)
    );
  },
  tests_short: (result: ReachTest): string => {
    if (result.state === "unread") return reachFailureWords(result.reason);
    return [
      result.state === "tested"
        ? `${result.tested} pairs tested, ${result.denied === undefined ? "denied pairs were not counted" : `${result.denied} denied`}`
        : "tests not recorded",
      result.hidden === undefined ? "items left off the list were not counted" : `${result.hidden} not shown`,
    ]
      .filter(Boolean)
      .join("; ");
  },
} as const;
