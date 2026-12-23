// Defend on and off, and its effective configuration (the authority design's Defend kinds). One reading for every
// reader of a fold: the gate (GATE_NEEDS_DEFEND), the Defend verifier's judge, setup and the console all take
// `FoldState.defend` (defend-on.ts), so none can plan, judge or show Defend differently from another.
//
// Two paths turn Defend on at launch, neither needing a Witness:
//   at once       genesis carries the Defend choice, and it is effective once the founder's A17 terminal readback is
//                 recorded (genesiscarry.ts `a17ReadbackRecord`), or a Witness has read genesis back. Genesis ranks
//                 before every record: it is position 0.
//   without a     an applied `defend.enable` (class defend, at once with two keepers, a 1-hour solo lock,
//   terminal      vetoable, noticed): its body is the shape genesis carries. It replaces whatever was on before it.
// `defend.settings` changes the fields it names on the configuration in effect; one applied while Defend is off
// changes nothing (the next `defend.enable` carries its own settings). `defend.disable` turns Defend off.
// `protected_add` and `protected_remove` are deltas, not values: they fold into one protected list
// over the list in effect (add, then remove, by id, without duplicates), so "Protect B" leaves A protected and
// "Stop protecting A" ends A's protection, exactly as the signed words say. Every other field replaces the one before.
//
// Ruling: a disable is not final for the generation. A `defend.enable` that takes effect after it turns Defend on
// again; the newest applied on/off record decides. The authority design's Defend kinds class `defend.disable` as
// stopping new acts and firings, never as retiring Defend (kinds table); puts "Turn on" and "Turn off" side by side in
// Settings › Defend and retires "genesis-only enablement in practice"; and a re-enable pays exactly what a first enable
// pays (its own lock, at once with two approvers and 1 hour with one; vetoable, mailed notice), so allowing it gives a thief of one key nothing a first enable would not.
//
// Defend's reach is its own signed scope intersected with the watch scope in effect: an account or cluster outside
// watch scope is never in Defend's effective scope, and widening watch scope later widens Defend only up to what was
// signed. A scope that exceeds watch scope is not refused; what lies outside is dropped, and `signed_scope` keeps what
// the keepers signed.
//
// This file imports only sibling kernel files. Nothing here reads text into a sentence.

import {
  type BreakGlass,
  type CarriedDefend,
  type DefendClass,
  type DefendSettingsChange,
  type HoldMode,
  readDeployAssumers,
} from "../genesiscarry.js";
import type { Json } from "../strictjson.js";

export interface DefendScope {
  readonly accounts: readonly string[];
  readonly clusters: readonly string[];
}

/** The Defend configuration in effect. */
export interface DefendConfig {
  /** Genesis's carried choice (the readback or the Witness), or an applied `defend.enable`. */
  readonly source: "genesis" | "record";
  /** The `defend.enable` that turned it on; null for genesis. */
  readonly by: string | null;
  /** Effective record time or genesis ledger time in epoch milliseconds. Null if unavailable. */
  readonly since_ms: number | null;
  readonly classes: readonly DefendClass[];
  /** The signed scope intersected with the watch scope in effect. */
  readonly scope: DefendScope;
  /** The scope as the keepers signed it. */
  readonly signed_scope: DefendScope;
  /** One hold mode per account in the effective scope. */
  readonly hold: readonly HoldMode[];
  readonly release_keyset_sha256: string;
  readonly breakglass: readonly BreakGlass[];
  /**
   * The protected ids in effect: every `protected_add` folded in, less every later `protected_remove`, in first-added
   * order. The judge's protected set reads this, never a settings field.
   */
  readonly protected: readonly string[];
  /** Every other `defend.settings` field in effect, as signed (never `protected_add` or `protected_remove`). */
  readonly settings: Readonly<Record<string, Json>>;
  /** The applied `defend.settings` records folded in since it turned on, in effect order. */
  readonly settings_by: readonly string[];
}

/**
 * The signed deploy-assumer snapshot in effect (item 2): genesis's, or the newest `defend.settings` or `defend.enable`
 * that carried one. Null when none was ever signed: then no role is protected as a deploy assumer.
 */
export function signedDeployAssumers(cfg: Pick<DefendConfig, "settings">): readonly BreakGlass[] | null {
  const v = cfg.settings.deploy_assumers;
  return v === undefined ? null : readDeployAssumers(v);
}

/** A way Defend is waiting to come on. */
export type DefendPending =
  /** Genesis carried Defend; it takes effect when the founder's A17 terminal readback is recorded. */
  | { readonly path: "readback" }
  /** Genesis carried Defend without a Defend licence: it never takes effect; a `defend.enable` signed under one can. */
  | { readonly path: "licence" }
  /** A `defend.enable` waiting for approvals (`apply_at_ms` null) or for its waiting period to end. */
  | {
      readonly path: "enable";
      readonly body_sha256: string;
      readonly seq: number | null;
      readonly apply_at_ms: number | null;
      /** The Defend fields it would turn on, for its notice to the owner address. */
      readonly defend: CarriedDefend;
    };

export interface DefendStatus {
  /** The configuration in effect, or null when Defend is off. */
  readonly on: DefendConfig | null;
  /** The applied `defend.disable` that turned it off, when the newest applied on/off record is one. */
  readonly off_by: string | null;
  readonly pending: readonly DefendPending[];
}

export const DEFEND_OFF: DefendStatus = Object.freeze({ on: null, off_by: null, pending: Object.freeze([]) });

/** One applied Defend record, in the order the fold applied them. Only class `defend` records are given. */
export type DefendApplied =
  | {
      readonly kind: "defend.enable";
      readonly body_sha256: string;
      readonly at_ms: number;
      readonly defend: CarriedDefend;
    }
  | { readonly kind: "defend.disable"; readonly body_sha256: string; readonly at_ms: number }
  | {
      readonly kind: "defend.settings";
      readonly body_sha256: string;
      readonly at_ms: number;
      readonly change: DefendSettingsChange;
    };

export interface DefendWaiting {
  readonly body_sha256: string;
  readonly seq: number | null;
  readonly apply_at_ms: number | null;
  readonly defend: CarriedDefend;
}

export interface DefendInput {
  /**
   * Genesis's carried choice, whether its readback (or a Witness) made it effective, and whether genesis carried a
   * Defend licence with it (absent: it did); null when genesis carried none. It is on only when both hold.
   */
  readonly carried: {
    readonly defend: CarriedDefend;
    readonly effective: boolean;
    readonly licensed?: boolean;
    readonly genesis_lm?: number | null;
  } | null;
  readonly applied: readonly DefendApplied[];
  /** Every `defend.enable` still pending or locked. */
  readonly waiting: readonly DefendWaiting[];
  /** The `scope.accounts` and `scope.clusters` values in effect. */
  readonly watch: { readonly accounts: Json | undefined; readonly clusters: Json | undefined };
}

/** Whether a watch scope value (`{mode, accounts|clusters}`) watches `x`. A value the fold cannot read watches it. */
function watches(v: Json | undefined, field: "accounts" | "clusters", x: string): boolean {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return true;
  const o = v as { readonly [k: string]: Json };
  const items = Array.isArray(o[field]) ? (o[field] as readonly Json[]) : [];
  if (o.mode === "only") return items.includes(x);
  if (o.mode === "except") return !items.includes(x);
  return true;
}

const DELTAS = ["protected_add", "protected_remove"] as const;

function ids(v: Json | undefined): readonly string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** `before`, plus `protected_add`, less `protected_remove`, deduplicated by id. */
function protectedAfter(before: readonly string[], change: Readonly<Record<string, Json>>): readonly string[] {
  const out: string[] = [];
  for (const id of [...before, ...ids(change.protected_add)]) if (!out.includes(id)) out.push(id);
  const removed = new Set(ids(change.protected_remove));
  return Object.freeze(out.filter((id) => !removed.has(id)));
}

/** The protected identities in a first Defend approval, before later changes. */
export function initialDefendProtected(settings: Readonly<Record<string, Json>>): readonly string[] {
  return protectedAfter([], settings);
}

/** The settings fields that replace: everything but the protected deltas. */
function replacing(change: Readonly<Record<string, Json>>): Record<string, Json> {
  const out: Record<string, Json> = {};
  for (const [k, v] of Object.entries(change)) if (!(DELTAS as readonly string[]).includes(k)) out[k] = v;
  return out;
}

const ACCOUNT_OF_CLUSTER = /^arn:aws:eks:[^:]+:(\d{12}):cluster\//;

function configOf(
  d: CarriedDefend,
  source: DefendConfig["source"],
  by: string | null,
  since: number | null,
  watch: DefendInput["watch"],
): DefendConfig {
  const accounts = d.scope.accounts.filter((a) => watches(watch.accounts, "accounts", a));
  const clusters = d.scope.clusters.filter(
    (c) => watches(watch.clusters, "clusters", c) && accounts.includes(ACCOUNT_OF_CLUSTER.exec(c)?.[1] ?? ""),
  );
  return Object.freeze({
    source,
    by,
    since_ms: since,
    classes: d.classes,
    scope: Object.freeze({ accounts: Object.freeze(accounts), clusters: Object.freeze(clusters) }),
    signed_scope: d.scope,
    hold: Object.freeze(d.hold.filter((h) => accounts.includes(h.account_id))),
    release_keyset_sha256: d.release_keyset_sha256,
    breakglass: d.settings.breakglass,
    protected: initialDefendProtected(d.settings.other),
    settings: Object.freeze(replacing(d.settings.other)),
    settings_by: Object.freeze([]),
  });
}

/** Defend's state from genesis's carry and the applied Defend records, newest on/off record deciding. */
export function defendStatus(input: DefendInput): DefendStatus {
  let on: DefendConfig | null =
    input.carried?.effective === true && input.carried.licensed !== false
      ? configOf(input.carried.defend, "genesis", null, input.carried.genesis_lm ?? null, input.watch)
      : null;
  let offBy: string | null = null;
  let onOff = false;
  for (const r of input.applied) {
    if (r.kind === "defend.enable") {
      on = configOf(r.defend, "record", r.body_sha256, r.at_ms, input.watch);
      offBy = null;
      onOff = true;
    } else if (r.kind === "defend.disable") {
      on = null;
      offBy = r.body_sha256;
      onOff = true;
    } else if (on !== null) {
      on = Object.freeze({
        ...on,
        breakglass: r.change.breakglass ?? on.breakglass,
        protected: protectedAfter(on.protected, r.change.other),
        settings: Object.freeze({ ...on.settings, ...replacing(r.change.other) }),
        settings_by: Object.freeze([...on.settings_by, r.body_sha256]),
      });
    }
  }
  const pending: DefendPending[] = [];
  if (input.carried !== null && !onOff) {
    if (!input.carried.effective) pending.push(Object.freeze({ path: "readback" }));
    if (input.carried.licensed === false) pending.push(Object.freeze({ path: "licence" }));
  }
  for (const w of input.waiting) {
    pending.push(
      Object.freeze({
        path: "enable",
        body_sha256: w.body_sha256,
        seq: w.seq,
        apply_at_ms: w.apply_at_ms,
        defend: w.defend,
      }),
    );
  }
  return Object.freeze({ on, off_by: offBy, pending: Object.freeze(pending) });
}
