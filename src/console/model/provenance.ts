import type { DashboardInput } from "../../render/dashboard-types.js";
import { PASS_THROUGH, type PassThrough, passThroughOf } from "../../rules/pass-through.js";

type BoardFinding = DashboardInput["findings"][number];
type Severity = BoardFinding["severity"];

/** How sure Warden is of a finding: its own evidence, another service's claim, or an input it could not read. */
export type Basis = "confirmed" | "provider" | "inferred";

export const isPassThrough = (f: Pick<BoardFinding, "rule_id" | "title">): boolean => passThroughOf(f) !== undefined;

export function basisOf(f: Pick<BoardFinding, "rule_id" | "title" | "state">): Basis {
  if (isPassThrough(f)) return "provider";
  return f.state === "UNOBSERVED" ? "inferred" : "confirmed";
}

// The board row's title is `<title> · <provider type> (<short id>)` (run/digest.ts): the type is what groups them.
const TYPED = / · (.+) \([1-9A-HJ-NP-Za-km-z]{8}\)$/;

/** The provider's own finding type a pass-through row names, or null for any other row. */
export function providerTypeOf(f: Pick<BoardFinding, "rule_id" | "title">): string | null {
  const entry = passThroughOf(f);
  if (entry === undefined) return null;
  // A row whose type was withheld or not recorded names none: it is never folded with another row on a guess.
  const type = TYPED.exec(f.title.slice(entry.title.length))?.[1];
  // The rule writes "unknown" where the provider's type did not read as a type (rules/core/V-019.ts token).
  return type === undefined || type === "unknown" ? null : type;
}

/** The provider a set of pass-through rows comes from; the one provider today, named from the table. */
export function providerName(rows: readonly Pick<BoardFinding, "rule_id" | "title">[]): string {
  const names = [...new Set(rows.flatMap((f) => passThroughOf(f)?.provider ?? []))];
  return names.length === 1 ? (names[0] as string) : (PASS_THROUGH[0] as PassThrough).provider;
}

export interface ProvenanceCounts {
  /** Open provider alerts, counted apart from Warden's own. */
  readonly provider: number;
  readonly providerBy: Readonly<Record<Severity, number>>;
  /** Warden's own open findings by severity: the headline's critical and high. */
  readonly wardenBy: Readonly<Record<Severity, number>>;
}

export function provenanceCounts(open: readonly BoardFinding[]): ProvenanceCounts {
  const zero = (): Record<Severity, number> => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  const providerBy = zero();
  const wardenBy = zero();
  let provider = 0;
  for (const f of open) {
    if (isPassThrough(f)) {
      provider += 1;
      providerBy[f.severity] += 1;
    } else wardenBy[f.severity] += 1;
  }
  return { provider, providerBy, wardenBy };
}
