import type { Json } from "../authority/kernel/strictjson.js";

// Drills (step 5, 3.19 "Enabling").

/** The second reading a drill goes through: the signed `assurance.second_path`, else the email confirmation. */
export type DrillPath = "mail" | "terminal";

export function drillPath(secondPath: Json | undefined): DrillPath {
  return secondPath === "terminal" ? "terminal" : "mail";
}

/** The path in words, as the signing page says it. */
export const DRILL_PATH_WORDS: Readonly<Record<DrillPath, string>> = Object.freeze({
  mail: "the four words from the Warden email",
  terminal: "a signature from the terminal",
});

export const DRILL_WORDS = Object.freeze({
  reference_refused: "Dry runs are available only for new actions.",
  /** The review page's second button. */
  button: "Test run",
  /** The hand-off page's title for a drill. */
  handoff: "Sign a test run",
  /** The first line of a drill's review and act page. */
  lead: "A test run checks authorization and changes nothing.",
  /** The act page's banner, where a real act says it changes your estate. */
  banner: "Test run: nothing changes",
  /** The verifier's mail for a drill: its first word. */
  mail: "TEST RUN",
});

/** How a drill gets its second reading, and why it has no hold. */
export function drillSecondWords(path: DrillPath): string {
  return `A test run uses ${DRILL_PATH_WORDS[path]} and skips the hold.`;
}

/** The install's drill step (A17): one line per keeper, through the path the policy names. */
export function installDrillLines(keepers: readonly string[], path: DrillPath): string[] {
  return [...new Set(keepers)].map(
    (k) => `${k}: test run with ${DRILL_PATH_WORDS[path]}. No hold or changes. Look for ${DRILL_WORDS.mail} in email.`,
  );
}

/** A drill the verifier passed: its act, when, and the keepers whose signatures are on its request. */
export interface PassedDrill {
  readonly act12: string;
  readonly at_ms: number;
  readonly keepers: readonly string[];
}

export interface DrillRow {
  readonly keeper_id: string;
  /** The keeper's first passed drill, or null when none was found. */
  readonly drilled: { readonly act12: string; readonly at_ms: number } | null;
}

/** One row per keeper: the earliest drill that keeper signed and the verifier passed. */
export function drillTally(keepers: readonly string[], passed: readonly PassedDrill[]): DrillRow[] {
  const sorted = [...passed].filter((p) => Number.isFinite(p.at_ms)).sort((a, b) => a.at_ms - b.at_ms);
  return [...new Set(keepers)].map((keeper_id) => {
    const first = sorted.find((p) => p.keepers.includes(keeper_id));
    return { keeper_id, drilled: first === undefined ? null : { act12: first.act12, at_ms: first.at_ms } };
  });
}
