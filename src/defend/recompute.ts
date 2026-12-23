// The scanner's recompute of the verifier's verdicts (item 7, 3.17).

import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { AnchorJudge, AnchorVerdict } from "../cli/verify-defend.js";
import { type AccountId, tokenOr } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import { actHash } from "../verifier/challenge.js";
import { ACT_CHECKS, type ActContext } from "../verifier/judge/checks.js";
import type { Roster } from "../verifier/judge/quorum.js";
import { MATCHES_SUGGESTION } from "../verifier/judge/suggest.js";
import { DECIDING_KINDS } from "../verifier/parse.js";
import { parseActRequest } from "../verifier/signed-request.js";

type Obj = { readonly [key: string]: Json };

/** Why a recomputed verdict disagrees with the ledger. Closed words. */
export const SPLIT_REASONS = Object.freeze([
  "binding",
  "schema",
  "replay",
  "signature",
  "suggestion",
  "anchor",
] as const);
export type SplitReason = (typeof SPLIT_REASONS)[number];

/** The checks of ACT_CHECKS this recompute runs, in their order. */
export const RECOMPUTED_CHECKS = Object.freeze([3, 5, 7] as const);

/** The most distinct authority anchors folded in one run, newest verdicts first; an older one past it is unproven. */
export const MAX_RECOMPUTE_ANCHORS = 32;

export interface VerdictSplit {
  readonly seq: number;
  readonly act12: string;
  readonly kind: "accepted" | "refused" | "standing_fired";
  readonly why: SplitReason;
  /** The ACT_CHECKS number that disagreed; null for the binding. */
  readonly check: number | null;
}

export interface RecomputeInput {
  /** The undo ledger's entries, strictly read and folded (the chain already holds), oldest first. */
  readonly entries: readonly Obj[];
  /** This install: the instance and the hub the verifier serves. */
  readonly env: { readonly instance_id: string; readonly hub_account_id: string };
  /** What the authority chain says of an anchor; null when the authority ledger could not be read at all. */
  readonly anchors: AnchorJudge | null;
}

export interface RecomputeResult {
  readonly accepted: number;
  readonly refused: number;
  /** Accepted verdicts every recomputed check ran on. */
  readonly recomputed: number;
  /** Accepted verdicts not recomputed: the authority input unread or unfoldable, or past this run's anchor budget. */
  readonly unproven: number;
  /** Refusals judged again from their embedded request: their reason was a recomputed check's own. */
  readonly refused_recomputed: number;
  /** Such refusals whose keeper set could not be folded: not judged, never agreed. */
  readonly refused_unproven: number;
  /** Night watch firings' acts, each bound to its body. */
  readonly fired: number;
  readonly splits: readonly VerdictSplit[];
}

const SIG_REFUSALS: ReadonlySet<string> = new Set(["signature", "not_keeper", "frozen", "key_class_changed"]);

function notRead(): never {
  throw new Error("a recomputed check read the moment");
}

/** The keeper set with every counter mark cleared: cryptography and standing only (see the header). */
function cleanRoster(r: Roster): Roster {
  return {
    ...r,
    defend_marks: new Map(),
    keepers: r.keepers.map((k) => ({
      ...k,
      credentials: k.credentials.map((c) => ({ ...c, mark: { last_counter: 0, last_counter_at: 0 } })),
    })),
  };
}

/** The context the recomputed checks read; everything they do not read throws, so a new dependency fails loudly. */
function contextFor(i: RecomputeInput, stored: string, at_ms: number, decided: ReadonlySet<string>, roster: Roster) {
  const ctx: ActContext = {
    stored,
    last_modified_ms: at_ms,
    now: { early: at_ms, late: at_ms },
    env: i.env,
    license: notRead,
    get enablement(): never {
      return notRead();
    },
    replay: { verdict_exists: (h) => decided.has(h), decided: (h) => decided.has(h) },
    get fold(): never {
      return notRead();
    },
    roster,
    confirmations: [],
    cancelled: false,
    live_act: null,
  };
  return ctx;
}

type Resolved =
  | { readonly kind: "roster"; readonly roster: Roster }
  | { readonly kind: "split" }
  | { readonly kind: "unproven" };

const SETTLED = Object.freeze({
  split: Object.freeze({ kind: "split" as const }),
  unread: Object.freeze({ kind: "unproven" as const }),
});

function anchorOf(e: Obj): { seq: number; hash: string; at_ms: number } {
  const anchor = (
    typeof e.authority_anchor === "object" && e.authority_anchor !== null ? e.authority_anchor : {}
  ) as Obj;
  return { seq: Number(anchor.seq), hash: String(anchor.hash), at_ms: Date.parse(String(e.at)) };
}

const isAccepted = (e: Obj): boolean =>
  e.kind === "accepted" && typeof e.act_hash === "string" && typeof e.request === "object" && e.request !== null;

/** The refusal reasons a recomputed check gives, by check: the only refusals judged again from the ledger. */
const REFUSAL_CHECK: ReadonlyMap<string, 3 | 7> = new Map([
  ["schema", 3],
  ["signature", 7],
  ["not_keeper", 7],
  ["frozen", 7],
  ["key_class_changed", 7],
]);

const isRejudged = (e: Obj): boolean =>
  e.kind === "refused" &&
  typeof e.act_hash === "string" &&
  typeof e.request === "object" &&
  e.request !== null &&
  REFUSAL_CHECK.has(String(e.refusal));

/** An entry whose keeper set at its anchor is needed: an accepted act, or a refusal judged again. */
const needsAnchor = (e: Obj): boolean => isAccepted(e) || isRejudged(e);

/**
 * Each accepted entry's anchor, judged newest first so the budget is spent on the verdicts a replaced verifier would
 * write: a roster to judge it by, a split, or unproven (the input unread, or past the budget).
 */
function resolveAnchors(i: RecomputeInput): Map<number, Resolved> {
  const out = new Map<number, Resolved>();
  const seen = new Map<string, AnchorVerdict>();
  const judged = new Set<string>();
  for (let n = i.entries.length - 1; n >= 0; n--) {
    const e = i.entries[n] as Obj;
    if (!needsAnchor(e)) continue;
    if (i.anchors === null) {
      out.set(n, { kind: "unproven" });
      continue;
    }
    const a = anchorOf(e);
    const key = `${a.seq}:${a.hash}`;
    const memo = `${key}:${a.at_ms}`;
    let v = seen.get(memo);
    if (v === undefined) {
      if (!judged.has(key) && judged.size >= MAX_RECOMPUTE_ANCHORS) {
        out.set(n, { kind: "unproven" });
        continue;
      }
      judged.add(key);
      v = i.anchors(a);
      seen.set(memo, v);
    }
    out.set(n, v.kind === "roster" ? { kind: "roster", roster: cleanRoster(v.roster) } : SETTLED[v.kind]);
  }
  return out;
}

export function recomputeVerdicts(i: RecomputeInput): RecomputeResult {
  const decided = new Set<string>();
  const resolved = resolveAnchors(i);
  const splits: VerdictSplit[] = [];
  let accepted = 0;
  let refused = 0;
  let recomputed = 0;
  let unproven = 0;
  let refused_recomputed = 0;
  let refused_unproven = 0;
  let fired = 0;

  i.entries.forEach((e, n) => {
    const h = typeof e.act_hash === "string" ? e.act_hash : null;
    const firing = e.kind === "standing_fired" && typeof e.firing === "object" && e.firing !== null;
    const deciding = (DECIDING_KINDS as readonly string[]).includes(String(e.kind)) || firing;
    if (e.kind === "refused") refused++;
    if (firing && h !== null) {
      fired++;
      const body = e.firing as Obj;
      const split = (why: SplitReason, check: number | null) =>
        splits.push({ seq: Number(e.seq), act12: h.slice(0, 12), kind: "standing_fired", why, check });
      if (actHash(canon(body)) !== h) split("binding", null);
      else if (body.instance_id !== i.env.instance_id || body.hub_account_id !== i.env.hub_account_id)
        split("schema", 3);
    }
    if (isRejudged(e) && h !== null) {
      const seq = Number(e.seq);
      const request = e.request as Obj;
      const stored = canon(request);
      const parsed = parseActRequest(stored);
      const anchor: Resolved = resolved.get(n) ?? { kind: "unproven" };
      const check = REFUSAL_CHECK.get(String(e.refusal)) as 3 | 7;
      const split = (why: SplitReason, c: number | null) =>
        splits.push({ seq, act12: h.slice(0, 12), kind: "refused", why, check: c });
      if (!parsed.ok || actHash(parsed.value.body_c14n) !== h) split("binding", null);
      else if (anchor.kind === "split") split("anchor", null);
      else if (anchor.kind === "unproven") refused_unproven++;
      else {
        // Checks 3 then 7, as the verifier runs them: the refusal stands when the check it names refuses too.
        const st = { request: parsed.value, hash: h, signers: [], quorum: null };
        const ctx = contextFor(i, stored, Date.parse(String(e.at)), decided, anchor.roster);
        let stopped = false;
        for (const c of [3, 7] as const) {
          if (c > check) break;
          const run = ACT_CHECKS.find((x) => x.n === c);
          if (run === undefined) throw new RangeError(`ACT_CHECKS has no check ${c}`);
          if (run.run(ctx, st) !== null) {
            stopped = true;
            break;
          }
        }
        if (!stopped) split(check === 3 ? "schema" : "signature", check);
        refused_recomputed++;
      }
    }
    if (isAccepted(e) && h !== null) {
      accepted++;
      const seq = Number(e.seq);
      const act12 = h.slice(0, 12);
      const split = (why: SplitReason, check: number | null) =>
        splits.push({ seq, act12, kind: "accepted", why, check });
      const request = e.request as Obj;
      const stored = canon(request);
      const at_ms = Date.parse(String(e.at));
      const anchor: Resolved = resolved.get(n) ?? { kind: "unproven" };
      // The binding and need no keeper set.
      const parsed = parseActRequest(stored);
      if (parsed.ok && actHash(parsed.value.body_c14n) !== h) {
        split("binding", null);
      } else if (parsed.ok && e.matches_suggestion !== MATCHES_SUGGESTION) {
        split("suggestion", null);
      } else if (anchor.kind === "split") {
        // The chain does not hold the anchor, or it was not the head the verifier could have folded then.
        split("anchor", null);
      } else if (anchor.kind === "unproven") {
        // Checks 3 and 5 alone would be a partial recompute: the verdict stays unproven until its keepers are known.
        unproven++;
      } else {
        const st = { request: parsed.ok ? parsed.value : null, hash: h, signers: [], quorum: null };
        const ctx = contextFor(i, stored, at_ms, decided, anchor.roster);
        let ran = true;
        for (const c of RECOMPUTED_CHECKS) {
          const check = ACT_CHECKS.find((x) => x.n === c);
          if (check === undefined) throw new RangeError(`ACT_CHECKS has no check ${c}`);
          const stop = check.run(ctx, st);
          if (stop === null) continue;
          if (stop.outcome !== "refused") throw new RangeError(`check ${c} answered ${stop.outcome}`);
          if (c === 7 && !SIG_REFUSALS.has(stop.why)) {
            // A counter the clean marks cannot judge: not a disagreement, not a proof either.
            ran = false;
            break;
          }
          split(c === 3 ? "schema" : c === 5 ? "replay" : "signature", c);
          break;
        }
        if (ran) recomputed++;
        else unproven++;
      }
    }
    if (deciding && h !== null) decided.add(h);
  });
  return Object.freeze({
    accepted,
    refused,
    recomputed,
    unproven,
    refused_recomputed,
    refused_unproven,
    fired,
    splits: Object.freeze(splits),
  });
}

/** One DEFEND_VERDICT_SPLIT per disagreeing entry: the act's id and fixed words, never a name. */
export function verdictSplitSignals(r: RecomputeResult, hub: AccountId): SelfSignal[] {
  return r.splits.map((s) => ({
    code: "DEFEND_VERDICT_SPLIT",
    account: hub,
    subject: tokenOr(`act:${s.act12}`, "act"),
    facts: { seq: s.seq, check: s.check ?? 0, why: s.why },
  }));
}

export function verdictSplitReceipt(r: RecomputeResult): SelfCheckReceipt {
  const n = r.unproven + r.refused_unproven;
  const what =
    r.refused_unproven === 0 ? "accepted Defend verdict" : r.unproven === 0 ? "Defend refusal" : "Defend verdict";
  return n === 0
    ? { code: "DEFEND_VERDICT_SPLIT", status: "complete", sentence: null }
    : {
        code: "DEFEND_VERDICT_SPLIT",
        status: "partial",
        sentence: `${n} ${what}${n === 1 ? " was" : "s were"} not recomputed: no approver set at ${n === 1 ? "its" : "their"} signed-record anchor could be folded this run.`,
      };
}

/** The receipt of a run that could not read the undo ledger or gave no result. */
export function verdictSplitUnobserved(): SelfCheckReceipt {
  return {
    code: "DEFEND_VERDICT_SPLIT",
    status: "unobserved",
    sentence: "The undo ledger was not read, so the verifier's verdicts were not recomputed.",
  };
}
