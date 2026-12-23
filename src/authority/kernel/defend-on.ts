import type { Now } from "./clock.js";
import type { DecisionView, FoldState } from "./fold.js";
import type { DefendConfig, DefendPending } from "./kinds/defend.js";
import { checkStanddownRepeat, defendStanddownState, type StanddownSigning } from "./standdown.js";

// Whether Defend is on, decided once for every reader of a fold: the gate (GATE_NEEDS_DEFEND), the Defend verifier's
// judge, setup and the console. Three predicates that disagreed would let the gate plan the Defend write path while the
// judge treats Defend as off; there is one, and it is the fold's (kinds/defend.ts).

/** Every Defend kind but the stand-downs: class `defend`, always (verifier requirement 1). */
export const DEFEND_DECISION_KINDS: ReadonlySet<string> = new Set([
  "defend.enable",
  "defend.disable",
  "defend.resume",
  "defend.settings",
  "defend.order",
]);

/** Requirement 1: a Defend decision counts only applied, and only at class `defend`. */
export function admitsDefendDecision(d: DecisionView): boolean {
  return DEFEND_DECISION_KINDS.has(d.kind) && d.cls === "defend" && d.status === "applied";
}

/**
 * Whether Defend is on in this fold: genesis carried it and its A17 terminal readback is recorded (or a Witness
 * read genesis back), or an applied `defend.enable` turned it on; and no applied `defend.disable` took effect after
 * that. A disable is not final: a `defend.enable` that takes effect after it, having waited out its own lock with
 * notice, turns Defend on again.
 */
export function defendOn(state: Pick<FoldState, "defend">): boolean {
  return state.defend.on !== null;
}

/** The Defend configuration in effect (classes, effective scope, holds, break-glass, settings), or null when off. */
export function defendConfig(state: Pick<FoldState, "defend">): DefendConfig | null {
  return state.defend.on;
}

/** What is waiting to turn Defend on: the A17 readback of a genesis choice, or a `defend.enable` in its lock. */
export function defendPending(state: Pick<FoldState, "defend">): readonly DefendPending[] {
  return state.defend.pending;
}

function appliedAt(d: DecisionView): number {
  return d.effective_at ?? d.apply_at ?? d.lm;
}

/** Requirement 2, and a resume or countermand ending a pause. True while some `defend.pause` stands. */
export function pauseStands(state: FoldState, now: Now): boolean {
  const resumes = state.decisions.filter((d) => d.kind === "defend.resume" && admitsDefendDecision(d)).map(appliedAt);
  const pauses = state.standdowns.filter((s) => s.kind === "defend.pause");
  return defendStanddownStands(state, pauses, "defend", now, (sd) => resumes.some((at) => at > sd.lm));
}

/**
 * Whether one of these Defend stand-downs on one subject stands now: the kernel's stand-down state (a countermand,
 * an uncosigned one past its hour and a solo author's withdrawal end it), an uncosigned third in a row by one keeper
 * not honoured, a withdrawn or void record never counted, and `endedBy` for what ends it besides (a resume).
 */
export function defendStanddownStands(
  state: FoldState,
  standdowns: readonly FoldState["standdowns"][number][],
  target: string,
  now: Now,
  endedBy: (sd: FoldState["standdowns"][number]) => boolean = () => false,
): boolean {
  const prior: StanddownSigning[] = [];
  let stands = false;
  for (const sd of [...standdowns].sort((a, b) => a.lm - b.lm)) {
    if (sd.kind !== "defend.pause" && sd.kind !== "defend.order_end") continue;
    const signing: StanddownSigning = { author: sd.author, kind: sd.kind, target, lm: sd.lm };
    const repeat = checkStanddownRepeat(prior, signing);
    prior.push(signing);
    // An uncosigned third in a row by one keeper is not honoured; a cosigned one has a second keeper behind it.
    if (!repeat.ok && !sd.cosigned) continue;
    const decision = state.decisions.find((d) => d.body_sha256 === sd.body_sha256);
    if (decision !== undefined && (decision.status === "withdrawn" || decision.status === "void")) continue;
    if (endedBy(sd)) continue;
    const st = defendStanddownState({ ...sd, kind: sd.kind }, now);
    if (st.state === "standing") stands = true;
  }
  return stands;
}
