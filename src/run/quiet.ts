// The run's quiet decisions (.1, 3.12; principle 7), wired between the scope step's fold and the rules step's
// detection.

import { fromLastModified } from "../authority/kernel/clock.js";
import { ledgerPolicy, withLedgerPolicy } from "../config/ledger-policy.js";
import type { MeasuredQuiet } from "../model/board-quiet.js";
import type { AccountId, Finding, LoadedConfig } from "../model/index.js";
import { MEASURE_MAX_PER_RUN } from "../model/run-request.js";
import {
  effectiveQuiet,
  judgeExceptions,
  type KernelExceptions,
  measureAsks,
  type NewlyQuieted,
  type PolicyValues,
  type QuietOutcome,
  type UnverifiedMark,
  unverifiedExceptions,
  unverifiedQuiet,
} from "../policy/effective.js";
import { type QuietAsk, quietAsk } from "../policy/measure.js";
import type { SelfSignal } from "../rules/types.js";
import type { AuthorityRun } from "./authority.js";

/** What the rules step keeps of the run's quiet decisions, for the record. */
export interface RunQuietRecord {
  readonly newly_quieted: readonly NewlyQuieted[];
  readonly unverified: readonly UnverifiedMark[];
  /** The decisions held over their ceilings this run. */
  readonly held: readonly QuietOutcome[];
  /** What each quieting change the console asked about would quiet in this run (policy/measure.ts). */
  readonly asked: readonly MeasuredQuiet[];
}

export interface RunQuiet extends RunQuietRecord {
  /** The configuration detection applies this run: the ledger's, less every held decision. */
  readonly config: LoadedConfig;
  readonly signals: readonly SelfSignal[];
  /** How many detection passes the measurement took (0 when nothing was measured). */
  readonly measured: number;
}

export interface RunQuietInput {
  readonly authority: AuthorityRun | null;
  /** The configuration as the scope step left it (the ledger's policy on it). */
  readonly config: LoadedConfig;
  /** The configuration before the ledger's policy was put on it (composition `ledgerBase`). */
  readonly base: LoadedConfig | null;
  readonly account: AccountId;
  /** Detection under a configuration, with no lifecycle: pure, called once per measurement. */
  readonly detect: (config: LoadedConfig, preview?: boolean) => readonly Finding[];
  /** The changes the console asked the run to measure, newest first, as read from the bucket: unchecked. */
  readonly asks?: readonly unknown[];
}

const NOTHING: RunQuietRecord = Object.freeze({
  newly_quieted: Object.freeze([]),
  unverified: Object.freeze([]),
  held: Object.freeze([]),
  asked: Object.freeze([]),
});

/** The asked changes the kernel reads as quieting a ceilinged row now, each once, at most MEASURE_MAX_PER_RUN. */
function asksOf(state: RunQuietInput["authority"], raw: readonly unknown[]): readonly QuietAsk[] {
  if (state === null) return [];
  const out = new Map<string, QuietAsk>();
  for (const change of raw) {
    if (out.size >= MEASURE_MAX_PER_RUN) break;
    const ask = quietAsk(state.state, change);
    if (ask !== null && !out.has(ask.change_sha256)) out.set(ask.change_sha256, ask);
  }
  return [...out.values()];
}

/** Holds the run's quiet decisions to their ceilings, or marks what the last known good quieted while degraded. */
export function runQuiet(i: RunQuietInput): RunQuiet {
  const a = i.authority;
  if (a === null || i.base === null) return { ...NOTHING, config: i.config, signals: [], measured: 0 };
  const base = i.base;
  const state = a.state;
  const configFor = (values: PolicyValues): LoadedConfig =>
    withLedgerPolicy(base, ledgerPolicy({ source: "ledger", values }, state));
  let measured = 0;
  const detect = (values: PolicyValues, preview = false): readonly Finding[] => {
    measured += 1;
    return i.detect(configFor(values), preview);
  };
  // Quiet ends on the late reading: the instant the fold replayed its own values at.
  const at = fromLastModified(a.now.late);
  if (state.degraded === null) {
    const out = effectiveQuiet({ state, at, account: i.account, detect });
    const held = out.decisions.filter((d) => d.held);
    // What each change a keeper is drafting would quiet: the console drafts it against this list.
    const asked = measureAsks(state, asksOf(a, i.asks ?? []), (values) => detect(values, true));
    let config = held.length === 0 ? i.config : configFor(out.values);
    if ((state.exceptions ?? []).length === 0) {
      return { config, signals: out.signals, newly_quieted: out.newly_quieted, unverified: [], held, asked, measured };
    }
    measured += 1;
    const ex = judgeExceptions({ state, at, account: i.account, findings: i.detect(config) });
    if (ex.held.size > 0 || ex.named.size > 0) {
      // A held exception leaves detection; a class pass that matched a finding it does not name is applied to what it
      // names alone, so that match stays loud and the named ones stay quiet.
      config = {
        ...config,
        suppressions: config.suppressions.filter((x) => !ex.held.has(x.id)),
        class_acceptances: (config.class_acceptances ?? [])
          .filter((x) => !ex.held.has(x.id))
          .map((x) => {
            const only = ex.named.get(x.id);
            return only === undefined ? x : { ...x, only: [...only] };
          }),
      };
    }
    return {
      config,
      signals: [...out.signals, ...ex.signals],
      newly_quieted: [...out.newly_quieted, ...ex.newly_quieted],
      unverified: [],
      held: [...held, ...ex.decisions.filter((d) => d.held)],
      asked,
      measured,
    };
  }
  // Nothing to mark without a last known good that held a quiet-class change or an exception: no measurement at all.
  const quietHeld =
    Object.values(a.held.policy_changes).some((list) => list.some((c) => c.class === "quiet")) ||
    (a.held.exceptions ?? []).length > 0;
  if (a.held === state || !quietHeld) return { ...NOTHING, config: i.config, signals: [], measured: 0 };
  // Degraded: detection is on the defaults already (the scope step's projection of an empty view).
  const findings = i.detect(i.config);
  const out = unverifiedQuiet({ state, held: a.held, at, account: i.account, findings, detect });
  const quietedBy = (x: KernelExceptions): readonly Finding[] => {
    measured += 1;
    return i.detect({
      ...i.config,
      suppressions: [...i.config.suppressions, ...x.suppressions],
      class_acceptances: [...(i.config.class_acceptances ?? []), ...x.classes],
    });
  };
  const ex = unverifiedExceptions({ state, held: a.held, at, account: i.account, findings, quietedBy });
  return {
    config: i.config,
    signals: [...out.signals, ...ex.signals],
    newly_quieted: [],
    unverified: [...out.marks, ...ex.marks],
    held: [],
    asked: [],
    measured: measured + 1,
  };
}
