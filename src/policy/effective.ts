// The effective policy's quiet decisions, held to their ceilings.
//
// A quieting `policy.change` carries a ceiling: the most findings it may quiet in any run. Attribution is measured, not
// inferred from rule internals: detection runs once with every capped decision taken out (the loud run), and once per
// decision with only that one put back. A finding the full policy quiets that no single decision accounts for counts
// against every decision's ceiling (kernel/effect.ts `applyQuiet`), so nothing quiets outside a ceiling. A decision
// over its ceiling is held for the run: its findings stay loud and DECISION_BLAST_EXCEEDED is raised.
//
// While the fold is degraded detection goes loud; a finding the last known good quieted is UNVERIFIED_QUIET.
//
// A decision is keyed `key#index`, not by position alone: every change a genesis carried sits at position 0, so
// position alone would merge them and holding one would drop them all.
//
// Every subject and fact here is a record position, a finding id or a key from the kernel's table: never record text.
//
// Suppressions and class acceptances are attributed by the exception id the engine stamps on each finding it
// suppresses. A `pass.extend` raises its pass's ceiling by one only in a run that quiets the one finding it bound,
// never as a blank slot.

import type { AwsInstant } from "../authority/kernel/clock.js";
import {
  applyQuiet,
  basisId,
  MAX_QUIETS,
  type QuietDecisionRef,
  type QuietJudgement,
} from "../authority/kernel/effect.js";
import type { ExceptionView, FoldState, PassExtensionView } from "../authority/kernel/fold.js";
import { type ActiveChange, isNeverQuiet, policyRow, replayKey } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HeldQuiet, MeasuredQuiet } from "../model/board-quiet.js";
import {
  type AccountId,
  type ClassAcceptance,
  type Finding,
  type FindingId,
  type Suppression,
  sevRank,
} from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { applyClassAcceptances } from "./bind.js";
import type { QuietAsk } from "./measure.js";

/** One live quiet decision with a ceiling: the record's position, its key, its ceiling and its basis findings. */
export interface QuietDecision {
  readonly seq: number;
  /** For a change a genesis carried: its position in the old generation. */
  readonly carried_seq?: number;
  readonly key: string;
  readonly ceiling: number;
  readonly quiets: readonly string[];
}

/** Policy values by key, as the fold holds them; every key not named is at its default. */
export type PolicyValues = Readonly<Record<string, Json>>;

/** Detection under a set of policy values. Pure; called once per measurement. */
export type DetectFn = (values: PolicyValues) => readonly Finding[];

// Whether detection reads this fold's values: a clean, folded fold. The same test as authority/project.ts `policyView`,
// which this layer cannot import; src/defend/propose.lkg.test.ts holds the two equal.
export function ledgerOf(state: FoldState): boolean {
  return state.degraded === null && state.status === "folded";
}

function live(expiresMs: number | undefined, at: AwsInstant): boolean {
  return expiresMs === undefined || expiresMs > at;
}

/** A change's identity in a fold: its key and its place in that key's list. Unique where positions are not. */
const changeId = (key: string, index: number): string => `${key}#${index}`;

/** A live quiet-class change detection reads, with its identity. */
interface QuietEntry extends QuietDecision {
  readonly id: string;
  readonly capped: boolean;
  /** The basis the record itself was signed against, without its extensions: what "Newly quieted" is read against. */
  readonly signed: readonly string[];
  /** The ceiling the record itself was signed with. */
  readonly signed_ceiling: number;
  /** The findings its applied extensions bound. */
  readonly extensions: readonly PassFinding[];
}

type PassFinding = PassExtensionView["finding"];

/** The finding each applied `pass.extend` of one pass binds, in fold order. */
function extensionsOf(state: FoldState, kind: "accept_class" | "policy.change", seq: number): readonly PassFinding[] {
  return (state.pass_extensions ?? [])
    .filter((x) => x.target_kind === kind && x.target_seq === seq)
    .map((x) => x.finding);
}

/** Whether an extension's bound finding is this finding: same id and fingerprint, no louder than it was signed at. */
function bound(e: PassFinding, f: Finding): boolean {
  return (
    basisId(e.id) === basisId(f.finding_id) &&
    e.fingerprint === f.fingerprint &&
    sevRank(f.severity.assigned) <= sevRank(e.severity)
  );
}

/**
 * The findings of `quieted` outside the signed basis that an extension bound, by bare id. Its severity set its quorum
 * class, so a louder finding needs a new one; an extension whose finding is absent lets nothing through.
 */
function letThrough(
  signed: readonly string[],
  extensions: readonly PassFinding[],
  quieted: readonly Finding[],
): readonly string[] {
  if (extensions.length === 0) return [];
  const counted = new Set(signed.map(basisId));
  const out = new Set<string>();
  for (const f of quieted) {
    const bare = basisId(f.finding_id);
    if (!counted.has(bare) && extensions.some((e) => bound(e, f))) out.add(bare);
  }
  return [...out].sort();
}

// Record order: by position, then (for the many changes at position 0 a genesis carried) by old position and identity.
function byRecord(a: QuietEntry, b: QuietEntry): number {
  return a.seq - b.seq || (a.carried_seq ?? -1) - (b.carried_seq ?? -1) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/** Every live quiet-class change in a fold detection reads, capped or not, in record order. */
function quietEntries(state: FoldState, at: AwsInstant): readonly QuietEntry[] {
  if (!ledgerOf(state)) return [];
  const out: QuietEntry[] = [];
  for (const [key, list] of Object.entries(state.policy_changes)) {
    list.forEach((c, index) => {
      if (c.seq === undefined || c.class !== "quiet" || !live(c.expires_ms, at)) return;
      const signed = c.quiet?.quiets ?? [];
      // The most its extensions may raise its ceiling: the fold lists one per finding outside the basis, and a run
      // counts only those whose finding it quiets (`letThrough`).
      const extensions = c.quiet === undefined ? [] : extensionsOf(state, "policy.change", c.seq);
      const grown = extensions.map((e) => e.id);
      out.push({
        id: changeId(key, index),
        capped: c.quiet !== undefined,
        seq: c.seq,
        ...(c.carried_seq === undefined ? {} : { carried_seq: c.carried_seq }),
        key,
        ceiling: (c.quiet?.ceiling ?? 0) + grown.length,
        quiets: [...signed, ...grown],
        signed,
        signed_ceiling: c.quiet?.ceiling ?? 0,
        extensions,
      });
    });
  }
  return out.sort(byRecord);
}

const publicOf = ({ seq, carried_seq, key, ceiling, quiets }: QuietEntry): QuietDecision =>
  Object.freeze({ seq, ...(carried_seq === undefined ? {} : { carried_seq }), key, ceiling, quiets });

/** The capped quiet decisions in force at `at`, in record order. None for a fold detection does not read. */
export function quietDecisions(state: FoldState, at: AwsInstant): readonly QuietDecision[] {
  return Object.freeze(
    quietEntries(state, at)
      .filter((e) => e.capped)
      .map(publicOf),
  );
}

/** The fold's policy values with the changes `drop` names left out, replayed as the fold replays them (quiet decays). */
function valuesWithout(state: FoldState, at: AwsInstant, drop: ReadonlySet<string>): Record<string, Json> {
  const out: Record<string, Json> = {};
  for (const [key, list] of Object.entries(state.policy_changes)) {
    out[key] = replayKey(
      key,
      list.filter((_, index) => !drop.has(changeId(key, index))),
      at,
    ).value;
  }
  return out;
}

// Louder is a higher severity; a suppressed finding is quieter than any shown one.
function loudness(f: Finding): number {
  return f.state === "SUPPRESSED" ? -1 : sevRank(f.severity.assigned);
}

// A finding the lifecycle closed this run (RESOLVED) is not one detection raised: as absent as one never emitted. The
// run's detection carries the lifecycle (src/run/analyse.ts), so a measurement must not read a closed row as loud.
function byFingerprint(findings: readonly Finding[]): Map<string, Finding> {
  const out = new Map<string, Finding>();
  for (const f of findings) {
    if (f.state === "RESOLVED") continue;
    const had = out.get(f.fingerprint);
    if (had === undefined || loudness(f) > loudness(had)) out.set(f.fingerprint, f);
  }
  return out;
}

/** The findings of `loud` that `other` drops, suppresses or lowers, by finding id, sorted. */
function quieter(loud: readonly Finding[], other: readonly Finding[]): FindingId[] {
  const o = byFingerprint(other);
  const out: FindingId[] = [];
  for (const f of byFingerprint(loud).values()) {
    const g = o.get(f.fingerprint);
    if (g === undefined || loudness(g) < loudness(f)) out.push(f.finding_id);
  }
  return out.sort();
}

/** What detection applies for a fold, as `policyView` gives it: its values when clean, the defaults otherwise. */
export function foldValues(state: FoldState): PolicyValues {
  return ledgerOf(state) ? state.policy : {};
}

interface Attribution {
  readonly attribution: ReadonlyMap<string, readonly FindingId[]>;
  readonly unattributed: readonly FindingId[];
}

/**
 * Which of the changes `ids` names quiets which of `quieted` (the findings the full policy quiets against the loud
 * run): each decision put back alone over the loud policy. What no single decision accounts for is unattributed.
 */
function attribute(
  state: FoldState,
  at: AwsInstant,
  ids: readonly string[],
  quieted: readonly FindingId[],
  loud: readonly Finding[],
  detect: DetectFn,
): Attribution {
  const attribution = new Map<string, FindingId[]>();
  if (quieted.length === 0) return { attribution, unattributed: [] };
  const inFull = new Set(quieted);
  const seen = new Set<FindingId>();
  for (const one of ids) {
    const others = new Set(ids.filter((x) => x !== one));
    const found = quieter(loud, detect(valuesWithout(state, at, others))).filter((id) => inFull.has(id));
    for (const id of found) seen.add(id);
    attribution.set(one, found);
  }
  return { attribution, unattributed: quieted.filter((id) => !seen.has(id)) };
}

export interface QuietOutcome extends QuietJudgement {
  readonly key: string;
  /** For a change a genesis carried: its position in the old generation. */
  readonly carried_seq?: number;
}

export interface NewlyQuieted {
  readonly seq: number;
  readonly carried_seq?: number;
  readonly key: string;
  readonly finding_ids: readonly string[];
}

export interface EffectiveQuiet {
  /** What detection applies this run: the fold's values, less every held decision. */
  readonly values: PolicyValues;
  readonly decisions: readonly QuietOutcome[];
  /** The run report's "Newly quieted" section. */
  readonly newly_quieted: readonly NewlyQuieted[];
  readonly signals: readonly SelfSignal[];
}

export interface EffectiveQuietInput {
  readonly state: FoldState;
  /** The instant the fold's own values were replayed at: its late reading (quiet ends early). */
  readonly at: AwsInstant;
  readonly account: AccountId;
  readonly detect: DetectFn;
}

/** Holds each capped quiet decision to its ceiling for this run and lists what grew past its basis. */
export function effectiveQuiet(i: EffectiveQuietInput): EffectiveQuiet {
  const asIs = foldValues(i.state);
  const decisions = quietEntries(i.state, i.at).filter((e) => e.capped);
  if (decisions.length === 0) {
    return Object.freeze({ values: asIs, decisions: [], newly_quieted: [], signals: [] });
  }
  const ids = decisions.map((d) => d.id);
  const loud = i.detect(valuesWithout(i.state, i.at, new Set(ids)));
  const quieted = quieter(loud, i.detect(asIs));
  const { attribution, unattributed } = attribute(i.state, i.at, ids, quieted, loud, i.detect);
  // An extension's slot is its own finding's, as the loud run shows it. Newly quieted is read against the signed basis,
  // so a finding an extension let through is listed, with PASS_GREW, every run it is quieted.
  const loudById = new Map<string, Finding>();
  for (const f of byFingerprint(loud).values()) loudById.set(f.finding_id, f);
  const judged = applyQuiet(
    decisions.map((d) => {
      const mine = [...(attribution.get(d.id) ?? []), ...unattributed].flatMap((id) => loudById.get(id) ?? []);
      const through = letThrough(d.signed, d.extensions, mine);
      return { seq: d.seq, id: d.id, ceiling: d.signed_ceiling + through.length, quiets: d.signed };
    }),
    attribution,
    unattributed,
  );
  const outcomes: QuietOutcome[] = judged.map((j, n) => {
    const d = decisions[n] as QuietEntry;
    const { id: _id, ...rest } = j;
    return Object.freeze({
      ...rest,
      key: d.key,
      ...(d.carried_seq === undefined ? {} : { carried_seq: d.carried_seq }),
    });
  });
  const held = new Set(decisions.filter((_, n) => judged[n]?.held === true).map((d) => d.id));
  const signals: SelfSignal[] = [];
  const newly: NewlyQuieted[] = [];
  for (const o of outcomes) {
    const carried: Record<string, number> = o.carried_seq === undefined ? {} : { carried_seq: o.carried_seq };
    if (o.held) {
      signals.push({
        code: "DECISION_BLAST_EXCEEDED",
        account: i.account,
        subject: String(o.seq),
        facts: { key: o.key, ceiling: o.ceiling, quieted: o.quieted.length, ...carried },
      });
    } else if (o.newly.length > 0) {
      newly.push(Object.freeze({ seq: o.seq, ...carried, key: o.key, finding_ids: o.newly }));
      signals.push({
        code: "PASS_GREW",
        account: i.account,
        subject: String(o.seq),
        facts: { key: o.key, newly: o.newly.length, ...carried },
      });
    }
  }
  return Object.freeze({
    values: held.size === 0 ? asIs : valuesWithout(i.state, i.at, held),
    decisions: Object.freeze(outcomes),
    newly_quieted: Object.freeze(newly),
    signals: Object.freeze(signals),
  });
}

/**
 * What each asked change would quiet in this run, measured as a decision's quiets are. Nothing for a fold detection
 * does not read.
 */
export function measureAsks(state: FoldState, asks: readonly QuietAsk[], detect: DetectFn): readonly MeasuredQuiet[] {
  if (!ledgerOf(state) || asks.length === 0) return Object.freeze([]);
  const asIs = foldValues(state);
  const base = detect(asIs);
  return Object.freeze(
    asks.map((a) => {
      const ids = quieter(base, detect({ ...asIs, [a.key]: a.after })).map((id) => basisId(id));
      return Object.freeze({
        change_sha256: a.change_sha256,
        before_sha256: a.before_sha256,
        quiets: ids.slice(0, MAX_QUIETS),
        quiets_total: ids.length,
      });
    }),
  );
}

/** A held quiet decision as the board lists it: what it would have quieted, at most MAX_QUIETS of them by id. */
export function heldOnBoard(held: readonly QuietOutcome[]): readonly HeldQuiet[] {
  return Object.freeze(
    held.flatMap((o) => {
      if (policyRow(o.key)?.ceiling !== true) return [];
      const ids = [...new Set(o.quieted.map((id) => basisId(id)))].sort();
      return [
        Object.freeze({
          key: o.key,
          seq: o.seq,
          ...(o.carried_seq === undefined ? {} : { carried: true as const }),
          quieted: ids.slice(0, MAX_QUIETS),
          quieted_total: ids.length,
        }),
      ];
    }),
  );
}

// ---------------------------------------------------------------------------------------------------------------
// UNVERIFIED_QUIET

export interface UnverifiedMark {
  readonly finding_id: FindingId;
  /** The last known good's record that quieted it; null when only several together did. */
  readonly held_by: number | null;
  /** When that record is a change a genesis carried (`held_by` 0): its position in the old generation. */
  readonly carried_seq?: number;
}

export interface UnverifiedQuiet {
  readonly marks: readonly UnverifiedMark[];
  readonly signals: readonly SelfSignal[];
}

export interface UnverifiedQuietInput {
  /** This run's fold. */
  readonly state: FoldState;
  /** The state Defend and the license use: the last known good while `state` is degraded (run/authority.ts). */
  readonly held: FoldState;
  readonly at: AwsInstant;
  readonly account: AccountId;
  /** This run's findings, on the defaults a degraded fold applies. */
  readonly findings: readonly Finding[];
  readonly detect: DetectFn;
}

const NONE: UnverifiedQuiet = Object.freeze({ marks: Object.freeze([]), signals: Object.freeze([]) });

/** In a degraded fold, the findings the last known good quieted: shown, counted, not paged as new. */
export function unverifiedQuiet(i: UnverifiedQuietInput): UnverifiedQuiet {
  if (i.state.degraded === null || i.held === i.state || !ledgerOf(i.held)) return NONE;
  const quieted = quieter(i.findings, i.detect(foldValues(i.held)));
  if (quieted.length === 0) return NONE;
  const entries = quietEntries(i.held, i.at);
  const ids = entries.map((e) => e.id);
  const loud = i.detect(valuesWithout(i.held, i.at, new Set(ids)));
  const { attribution } = attribute(i.held, i.at, ids, quieted, loud, i.detect);
  const marks: UnverifiedMark[] = quieted.map((finding_id) => {
    const by = entries.find((e) => attribution.get(e.id)?.includes(finding_id) === true);
    if (by === undefined) return Object.freeze({ finding_id, held_by: null });
    return Object.freeze({
      finding_id,
      held_by: by.seq,
      ...(by.carried_seq === undefined ? {} : { carried_seq: by.carried_seq }),
    });
  });
  const signals: SelfSignal[] = marks.map((m) => ({
    code: "UNVERIFIED_QUIET",
    account: i.account,
    subject: m.finding_id,
    ...(m.held_by === null
      ? {}
      : { facts: { held_by: m.held_by, ...(m.carried_seq === undefined ? {} : { carried_seq: m.carried_seq }) } }),
  }));
  return Object.freeze({ marks: Object.freeze(marks), signals: Object.freeze(signals) });
}

// ---------------------------------------------------------------------------------------------------------------
// Suppressions and class acceptances

interface NamedRef extends QuietDecisionRef {
  /** What a bound extension lets through this run, beyond `quiets`. */
  readonly seen: readonly string[];
  /** It quiets only what the two lists name; absent, only its ceiling bounds what it quiets. */
  readonly namedOnly?: true;
}

/**
 * `applyQuiet` for a decision that quiets only what it names: `only` gets the bare ids it names, so each unnamed match
 * stays loud by itself.
 */
function applyNamed(
  refs: readonly NamedRef[],
  attribution: ReadonlyMap<string, readonly string[]>,
): { readonly judged: readonly QuietJudgement[]; readonly only: ReadonlyMap<string, readonly string[]> } {
  const only = new Map<string, readonly string[]>();
  const judged = applyQuiet(refs, attribution).map((j, n) => {
    const r = refs[n] as NamedRef;
    if (j.held || r.namedOnly !== true || r.id === undefined) return j;
    const named = new Set([...r.quiets, ...r.seen].map(basisId));
    const kept = j.quieted.filter((id) => named.has(basisId(id)));
    if (kept.length === j.quieted.length) return j;
    only.set(r.id, Object.freeze([...named].sort()));
    return Object.freeze({
      ...j,
      quieted: Object.freeze(kept),
      newly: Object.freeze(j.newly.filter((id) => named.has(basisId(id)))),
    });
  });
  return { judged, only };
}

/**
 * An exception as it was signed: the fold lists its basis, then each extended finding once, and adds one to its
 * ceiling per extended finding. Read apart again, so a run counts an extension only for the finding it bound.
 */
function signedPart(
  state: FoldState,
  x: ExceptionView,
): { readonly signed: readonly string[]; readonly ceiling: number; readonly extensions: readonly PassFinding[] } {
  const extensions = x.kind === "accept_class" ? extensionsOf(state, "accept_class", x.seq) : [];
  return {
    signed: x.quiets.slice(0, Math.max(0, x.quiets.length - extensions.length)),
    ceiling: x.ceiling - extensions.length,
    extensions,
  };
}

/** The id the engine stamps on a finding a kernel exception holds: its record's position. */
export function exceptionId(seq: number): string {
  return `K-${seq}`;
}

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

function inForce(x: ExceptionView, at: AwsInstant): boolean {
  return x.expires_ms > at;
}

export interface KernelExceptions {
  readonly suppressions: readonly Suppression[];
  readonly classes: readonly ClassAcceptance[];
}

const NO_EXCEPTIONS: KernelExceptions = Object.freeze({ suppressions: Object.freeze([]), classes: Object.freeze([]) });

/**
 * The fold's suppressions and class acceptances in force at `at`, as the engine applies them. None for a fold
 * detection does not read (degraded or not folded): detection goes loud. `drop` names exceptions held this run.
 */
export function kernelExceptions(
  state: FoldState,
  at: AwsInstant,
  drop: ReadonlySet<string> = new Set(),
): KernelExceptions {
  if (!ledgerOf(state)) return NO_EXCEPTIONS;
  const suppressions: Suppression[] = [];
  const classes: ClassAcceptance[] = [];
  for (const x of state.exceptions ?? []) {
    const id = exceptionId(x.seq);
    if (!inForce(x, at) || drop.has(id)) continue;
    const expires = iso(x.expires_ms);
    if (x.target !== undefined) {
      // The engine's model of a suppression. The created instant is when it took effect; reason and note are fixed
      // words: the signer's own reason is record text and never reaches detection.
      const created = iso(Math.min(x.effective_at ?? at, x.expires_ms - 1000));
      suppressions.push({
        id,
        rule_id: x.target.rule_id,
        fingerprint: x.target.fingerprint,
        ahash_at_suppression: x.target.ahash,
        // The closed word the record names; a false_positive counts against the rule's precision in the shadow ledger.
        // An older record names none.
        reason: x.reason_code ?? "accepted_risk",
        note: "signed record",
        owner: x.author,
        created,
        expires,
        max_severity: x.target.max_severity,
      });
    } else if (x.accept !== undefined) {
      classes.push({
        id,
        rule_id: x.accept.rule_id,
        facts: { ...x.accept.facts },
        max_severity: x.accept.max_severity,
        expires,
      });
    }
  }
  return Object.freeze({ suppressions: Object.freeze(suppressions), classes: Object.freeze(classes) });
}

export interface ExceptionJudgement {
  /** Exceptions over their ceilings this run, by id: detection applies the rest. */
  readonly held: ReadonlySet<string>;
  /**
   * Class passes that matched a finding they do not name, by id, each with the bare finding ids it names: detection
   * applies each to those alone (ClassAcceptance `only`), so an unnamed match stays loud and Needs you offers it.
   */
  readonly named: ReadonlyMap<string, readonly string[]>;
  readonly decisions: readonly QuietOutcome[];
  readonly newly_quieted: readonly NewlyQuieted[];
  readonly signals: readonly SelfSignal[];
}

/**
 * Holds each suppression and class acceptance to its ceiling and lists what grew past its basis. A class quiets only
 * what its basis names and its bound extensions let through, so a basis finding that resolved frees no slot for
 * another; every match counts against the ceiling.
 */
export function judgeExceptions(i: {
  readonly state: FoldState;
  readonly at: AwsInstant;
  readonly account: AccountId;
  readonly findings: readonly Finding[];
}): ExceptionJudgement {
  const views = ledgerOf(i.state) ? (i.state.exceptions ?? []).filter((x) => inForce(x, i.at)) : [];
  const empty: ExceptionJudgement = Object.freeze({
    held: new Set<string>(),
    named: new Map<string, readonly string[]>(),
    decisions: Object.freeze([]),
    newly_quieted: Object.freeze([]),
    signals: Object.freeze([]),
  });
  if (views.length === 0) return empty;
  const attribution = new Map<string, FindingId[]>();
  const quietedBy = new Map<string, Finding[]>();
  for (const f of byFingerprint(i.findings).values()) {
    const id = f.state === "SUPPRESSED" ? f.suppression?.id : undefined;
    if (id === undefined || !id.startsWith("K-")) continue;
    const list = attribution.get(id) ?? [];
    list.push(basisId(f.finding_id) as FindingId);
    attribution.set(id, list);
    quietedBy.set(id, [...(quietedBy.get(id) ?? []), f]);
  }
  const refs = views.map((x): NamedRef => {
    const id = exceptionId(x.seq);
    const { signed, ceiling, extensions } = signedPart(i.state, x);
    const through = letThrough(signed, extensions, quietedBy.get(id) ?? []);
    // A class quiets only what its keepers saw by name. A basis cut at its list limit counts more findings than it
    // names; those counted slots quiet nothing, so a match it could not name stays loud until an extension names it.
    return {
      seq: x.seq,
      id,
      ceiling: ceiling + through.length,
      quiets: signed,
      seen: through,
      ...(x.kind === "accept_class" ? { namedOnly: true as const } : {}),
    };
  });
  const { judged, only } = applyNamed(refs, attribution);
  const held = new Set<string>();
  const outcomes: QuietOutcome[] = [];
  const newly: NewlyQuieted[] = [];
  const signals: SelfSignal[] = [];
  judged.forEach((j, n) => {
    const x = views[n] as ExceptionView;
    const { id: _id, ...rest } = j;
    outcomes.push(Object.freeze({ ...rest, key: x.kind }));
    if (j.held) {
      held.add(exceptionId(x.seq));
      signals.push({
        code: "DECISION_BLAST_EXCEEDED",
        account: i.account,
        subject: String(x.seq),
        facts: { key: x.kind, ceiling: j.ceiling, quieted: j.quieted.length },
      });
    } else if (j.newly.length > 0) {
      newly.push(Object.freeze({ seq: x.seq, key: x.kind, finding_ids: j.newly }));
      signals.push({
        code: "PASS_GREW",
        account: i.account,
        subject: String(x.seq),
        facts: { key: x.kind, newly: j.newly.length },
      });
    }
  });
  return Object.freeze({
    held,
    named: only,
    decisions: Object.freeze(outcomes),
    newly_quieted: Object.freeze(newly),
    signals: Object.freeze(signals),
  });
}

/**
 * In a degraded fold, the findings the last known good's exceptions would quiet: shown, counted, not paged as new.
 */
export function unverifiedExceptions(i: {
  readonly state: FoldState;
  readonly held: FoldState;
  readonly at: AwsInstant;
  readonly account: AccountId;
  readonly findings: readonly Finding[];
  readonly quietedBy: (x: KernelExceptions) => readonly Finding[];
}): UnverifiedQuiet {
  if (i.state.degraded === null || i.held === i.state || !ledgerOf(i.held)) return NONE;
  const lkg = kernelExceptions(i.held, i.at);
  if (lkg.suppressions.length === 0 && lkg.classes.length === 0) return NONE;
  const loud = new Set(i.findings.filter((f) => f.state !== "SUPPRESSED").map((f) => f.fingerprint));
  // A class pass quiets only what it names (its basis and the findings extended into it), so a match it does not name
  // is not one the last known good quieted.
  const names = new Map<string, ReadonlySet<string>>();
  for (const x of i.held.exceptions ?? []) {
    if (x.accept !== undefined) names.set(exceptionId(x.seq), new Set(x.quiets.map(basisId)));
  }
  const marks: UnverifiedMark[] = [];
  for (const f of byFingerprint(i.quietedBy(lkg)).values()) {
    const id = f.state === "SUPPRESSED" ? f.suppression?.id : undefined;
    if (id === undefined || !id.startsWith("K-") || !loud.has(f.fingerprint)) continue;
    if (names.get(id)?.has(basisId(f.finding_id)) === false) continue;
    marks.push(Object.freeze({ finding_id: f.finding_id, held_by: Number(id.slice(2)) }));
  }
  marks.sort((a, b) => (a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0));
  const signals: SelfSignal[] = marks.map((m) => ({
    code: "UNVERIFIED_QUIET",
    account: i.account,
    subject: m.finding_id,
    facts: { held_by: m.held_by as number },
  }));
  return Object.freeze({ marks: Object.freeze(marks), signals: Object.freeze(signals) });
}

// ---------------------------------------------------------------------------------------------------------------
// A new resource matches an existing pass

/** A loud finding that a pass in force would quiet but never counted: "Needs you" offers `pass.extend` for it. */
export interface PassOffer {
  readonly kind: "accept_class" | "policy.change";
  /** The pass's record position. */
  readonly seq: number;
  readonly body_sha256: string;
  readonly finding: Finding;
  /** For an allowlist pass: its key. */
  readonly key?: string;
}

/** A held allowlist pass a genesis carried: it cannot be extended, only ended and signed again from the latest run. */
export interface CarriedHeld {
  readonly key: string;
  /** The loud findings it would quiet that its basis never named, by finding id, sorted. */
  readonly finding_ids: readonly FindingId[];
}

/** The live, capped quiet change at `seq` on `key` and its place in the key's list, or null. */
function capped(state: FoldState, at: AwsInstant, key: string, match: (c: ActiveChange) => boolean) {
  const list = state.policy_changes[key] ?? [];
  const index = list.findIndex(
    (c) => c.class === "quiet" && c.quiet !== undefined && live(c.expires_ms, at) && match(c),
  );
  const c = list[index];
  return c === undefined || c.quiet === undefined ? null : { c, quiet: c.quiet, index };
}

/**
 * The loud findings of `board` a held decision would quiet that its basis never named and no extension bound. A finding
 * about Warden itself, or of a rule nothing may quiet, is never one: no signature lets it through.
 */
function unseen(
  board: readonly Finding[],
  h: HeldQuiet,
  signed: readonly string[],
  extensions: readonly PassFinding[],
): Finding[] {
  const would = new Set(h.quieted);
  const counted = new Set(signed.map(basisId));
  return [...byFingerprint(board).values()].filter((f) => {
    const id = basisId(f.finding_id);
    if (f.state === "SUPPRESSED" || f.mode === "meta" || isNeverQuiet(f.rule_id)) return false;
    return would.has(id) && !counted.has(id) && !extensions.some((e) => bound(e, f));
  });
}

/**
 * The loud findings a pass in force matches that its basis never named and no extension bound as it is now (a finding
 * louder than its extension was signed at is offered again). An allowlist pass is offered only while the run held it
 * over its ceiling; a change a genesis carried never is (`carriedHeld`). Sorted by finding id.
 */
export function passOffers(
  state: FoldState,
  at: AwsInstant,
  findings: readonly Finding[],
  held: readonly HeldQuiet[] = [],
): readonly PassOffer[] {
  const out: PassOffer[] = [];
  const { classes } = kernelExceptions(state, at);
  if (classes.length > 0) {
    const views = new Map<string, ExceptionView>();
    for (const x of state.exceptions ?? []) if (x.accept !== undefined) views.set(exceptionId(x.seq), x);
    const now = iso(at);
    for (const f of byFingerprint(findings).values()) {
      if (f.state === "SUPPRESSED") continue;
      const applied = applyClassAcceptances([f], classes, now).findings[0];
      const id = applied?.state === "SUPPRESSED" ? applied.suppression?.id : undefined;
      const x = id === undefined ? undefined : views.get(id);
      if (x === undefined) continue;
      const { signed, extensions } = signedPart(state, x);
      if (signed.some((q) => basisId(q) === basisId(f.finding_id)) || extensions.some((e) => bound(e, f))) continue;
      out.push(Object.freeze({ kind: "accept_class" as const, seq: x.seq, body_sha256: x.body_sha256, finding: f }));
    }
  }
  if (ledgerOf(state)) {
    for (const h of held) {
      if (h.carried === true || h.seq < 1) continue;
      const at_ = capped(state, at, h.key, (c) => c.seq === h.seq && c.carried_seq === undefined);
      const body = at_ === null ? null : (state.policy_by[h.key]?.[at_.index] ?? null);
      if (at_ === null || body === null) continue;
      const extensions = extensionsOf(state, "policy.change", h.seq);
      for (const f of unseen(findings, h, at_.quiet.quiets, extensions)) {
        out.push(
          Object.freeze({ kind: "policy.change" as const, seq: h.seq, body_sha256: body, finding: f, key: h.key }),
        );
      }
    }
  }
  out.sort((a, b) =>
    a.finding.finding_id < b.finding.finding_id ? -1 : a.finding.finding_id > b.finding.finding_id ? 1 : 0,
  );
  return Object.freeze(out);
}

/**
 * The held allowlist passes a genesis carried, each with the loud findings it would quiet that its basis never named.
 * A `pass.extend` names a record of this generation only, so a carried pass cannot be widened: it is ended and signed
 * again from the latest run.
 */
export function carriedHeld(
  state: FoldState,
  at: AwsInstant,
  findings: readonly Finding[],
  held: readonly HeldQuiet[],
): readonly CarriedHeld[] {
  if (!ledgerOf(state)) return Object.freeze([]);
  const out: CarriedHeld[] = [];
  for (const h of held) {
    if (h.carried !== true) continue;
    // Every carried change sits at position 0, so the board cannot say which one on this key it held: what any of
    // them was signed against counts as seen.
    const carried = (state.policy_changes[h.key] ?? []).filter(
      (c) => c.seq === 0 && c.carried_seq !== undefined && c.class === "quiet" && c.quiet !== undefined,
    );
    if (!carried.some((c) => live(c.expires_ms, at))) continue;
    const signed = carried.flatMap((c) => c.quiet?.quiets ?? []);
    const ids = unseen(findings, h, signed, [])
      .map((f) => f.finding_id)
      .sort();
    if (ids.length > 0) out.push(Object.freeze({ key: h.key, finding_ids: Object.freeze(ids) }));
  }
  return Object.freeze(out);
}
