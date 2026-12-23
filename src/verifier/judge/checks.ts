// The act checks, in order. Each is a named entry of ACT_CHECKS; the first that fails writes one `refused` verdict with
// its code. A short quorum is not a refusal: the act waits as `pending_quorum` until `not_after`, or as `held` until
// its hold runs out.
//
// This file holds checks 1 to 8: license, enablement, schema, freshness, replay, fold health, signatures, quorum.
// Checks 9 to 15 (catalogue and protection, evidence, busy target, slots, re-observe, drill) are appended by the slices
// that build them; `passed` here means "1 to 8 passed", never "accepted".
//
// Pause, disable and a class switched off stop new work while allowing a signed undo or renewal of a live act.
// A broken or rolled-back fold or a tampered prefix still stops early undo; renewals use the last good roster.
//
// The request is parsed once before check 1, because checks 1 and 2 read its intent and class. A request that does
// not parse is judged as a new act by checks 1 and 2 (the strictest reading) and refused `schema` by check 3.

import { type Now, parseUtcSeconds } from "../../authority/kernel/clock.js";
import type { LicenseStatus } from "../../authority/kernel/licstate.js";
import type { RefusalCode } from "../actions/table.js";
import { actHash } from "../challenge.js";
import { defendLicenseGate } from "../license.js";
import { type ActRequest, type DefendClass, MAX_SPAN_S } from "../parse.js";
import { parseActRequest } from "../signed-request.js";
import {
  type AcceptedConfirm,
  type CountedSig,
  judgeQuorum,
  judgeSignatures,
  type LiveAct,
  type QuorumResult,
  type Roster,
} from "./quorum.js";
import { MATCHES_SUGGESTION, soloKeeperHold } from "./suggest.js";

/** What signed Defend authority says about enablement (the fold's `defend.enable`, `.disable`, `.pause`). */
export interface Enablement {
  readonly state: "off" | "enabled" | "disabled";
  readonly classes: readonly DefendClass[];
  readonly paused: boolean;
}

export interface ActContext {
  /** The request object's bytes, as stored. */
  readonly stored: string;
  /** The request object's S3 LastModified, epoch ms. */
  readonly last_modified_ms: number;
  readonly now: Now;
  readonly env: { readonly instance_id: string; readonly hub_account_id: string };
  readonly license: () => LicenseStatus;
  readonly enablement: Enablement;
  /** A final verdict key exists for the hash; the hash is in the decided index. */
  readonly replay: { readonly verdict_exists: (h: string) => boolean; readonly decided: (h: string) => boolean };
  /** Sweep step 2 and 3. */
  readonly fold: { readonly state: "healthy" | "ledger_broken" | "anchor_rollback"; readonly tampered: boolean };
  readonly roster: Roster;
  readonly confirmations: readonly AcceptedConfirm[];
  /** A valid `defend.cancel` names this act (verified by the cancel path). */
  readonly cancelled: boolean;
  /** The live act a renew or revert names, or null. */
  readonly live_act: LiveAct | null;
  /** The counters this act counted at its first judgement (a pending or held verdict's `signers`), by credential. */
  readonly counted?: ReadonlyMap<string, number>;
  /** A late notice starts the full solo hold from delivery. */
  readonly held_until_ms?: number;
  /**
   * Whether a keeper had spent the `defend_act` slots of this request's UTC day (hold.ts `keeperCapSpent` over the
   * sweep's listing). Absent: no keeper is past the cap.
   */
  readonly keeper_cap_spent?: (keeper_id: string) => boolean;
}

interface State {
  request: ActRequest | null;
  hash: string | null;
  signers: readonly CountedSig[];
  quorum: QuorumResult | null;
}

type Stop =
  | { readonly outcome: "refused"; readonly why: RefusalCode }
  | { readonly outcome: "pending_quorum"; readonly until_ms: number }
  | { readonly outcome: "held"; readonly until_ms: number; readonly hold_s: number };

export interface ActCheck {
  readonly n: number;
  readonly id: string;
  readonly refusals: readonly RefusalCode[];
  readonly run: (ctx: ActContext, st: State) => Stop | null;
}

const refuse = (why: RefusalCode): Stop => ({ outcome: "refused", why });

function intentOf(st: State): "apply" | "renew" | "revert" {
  const i = st.request?.body.intent;
  return i === "renew" || i === "revert" ? i : "apply";
}

function classOf(st: State): DefendClass | null {
  const c = st.request?.body.class;
  return c === "standard" || c === "critical" ? c : null;
}

function times(st: State): { created: number; not_after: number } {
  const b = st.request?.body;
  const created = parseUtcSeconds(String(b?.created));
  const not_after = parseUtcSeconds(String(b?.not_after));
  if (created === null || not_after === null) throw new RangeError("a parsed body has its times");
  return { created, not_after };
}

function plan(st: State): { readonly [k: string]: unknown } {
  return (st.request?.body.plan ?? {}) as { readonly [k: string]: unknown };
}

export const ACT_CHECKS: readonly ActCheck[] = Object.freeze([
  {
    n: 1,
    id: "license",
    refusals: ["unlicensed"],
    run: (ctx, st) => {
      // An early revert takes power away and never reads the license (license.ts LICENSE_FREE_OPS); only a new act
      // needs `defend`, and a renewal its grace. An unparsable request is judged as a new act.
      const intent = intentOf(st);
      const gate = defendLicenseGate(intent === "apply" ? "act" : intent, ctx.license, ctx.now);
      return gate.ok ? null : refuse("unlicensed");
    },
  },
  {
    n: 2,
    id: "enablement",
    refusals: ["class_disabled", "paused", "disabled"],
    run: (ctx, st) => {
      const e = ctx.enablement;
      if (e.state === "off") return refuse("disabled");
      if (intentOf(st) !== "apply") return null;
      if (e.state === "disabled") return refuse("disabled");
      if (e.paused) return refuse("paused");
      const cls = classOf(st);
      return cls !== null && !e.classes.includes(cls) ? refuse("class_disabled") : null;
    },
  },
  {
    n: 3,
    id: "schema",
    refusals: ["schema"],
    run: (ctx, st) => {
      const b = st.request?.body;
      if (b === undefined || (b.drill === true && b.intent !== "apply")) return refuse("schema");
      if (b.instance_id !== ctx.env.instance_id || b.hub_account_id !== ctx.env.hub_account_id) return refuse("schema");
      return null;
    },
  },
  {
    n: 4,
    id: "freshness",
    refusals: ["future", "expired", "stale"],
    run: (ctx, st) => {
      const { created, not_after } = times(st);
      if (ctx.last_modified_ms < created - 300_000) return refuse("future");
      // An act stored after its life is expired. One first seen after it is too; one already judged (it waited for
      // its quorum or its hold) is left to check 8, which names why it ran out and lets a hold that began in time end.
      if (ctx.last_modified_ms > not_after) return refuse("expired");
      if (ctx.now.late > not_after && ctx.counted === undefined) return refuse("expired");
      const cls = classOf(st) ?? "standard";
      return (not_after - created) / 1000 > MAX_SPAN_S[cls] ? refuse("stale") : null;
    },
  },
  {
    n: 5,
    id: "replay",
    refusals: ["replay"],
    run: (ctx, st) => {
      const h = st.hash as string;
      return ctx.replay.verdict_exists(h) || ctx.replay.decided(h) ? refuse("replay") : null;
    },
  },
  {
    n: 6,
    id: "fold",
    refusals: ["ledger_broken", "anchor_rollback", "tampered"],
    run: (ctx, st) => {
      if (intentOf(st) === "renew") return null;
      if (ctx.fold.state !== "healthy") return refuse(ctx.fold.state);
      return ctx.fold.tampered ? refuse("tampered") : null;
    },
  },
  {
    n: 7,
    id: "signatures",
    refusals: ["signature", "not_keeper", "frozen", "key_class_changed", "counter_regression"],
    run: (ctx, st) => {
      const r = st.request as ActRequest;
      const res = judgeSignatures(
        {
          tag: "WDD1",
          body_c14n: r.body_c14n,
          created_ms: times(st).created,
          last_modified_ms: ctx.last_modified_ms,
          ...(ctx.counted === undefined ? {} : { counted: ctx.counted }),
          cls: classOf(st) ?? "critical",
          renew: intentOf(st) === "renew",
          // A new standard act under the solo-keeper hold is signed at the `defend_critical` floor too.
          solo: soloKeeperHold({ cls: classOf(st) ?? "critical", intent: intentOf(st) }),
        },
        r.sigs,
        ctx.roster,
      );
      if (!res.ok) return refuse(res.why);
      st.signers = res.signers;
      return null;
    },
  },
  {
    n: 8,
    id: "quorum",
    refusals: ["class_mismatch", "terminal_required", "expired", "cancelled", "second_keeper_missing"],
    run: (ctx, st) => {
      const b = st.request?.body;
      const p = plan(st);
      const items = (p.items ?? []) as readonly { readonly time_box_s?: unknown }[];
      const q = judgeQuorum(
        {
          cls: classOf(st) ?? "critical",
          plan_cls: p.class === "standard" ? "standard" : "critical",
          intent: intentOf(st),
          past_cap: st.signers.some((s) => ctx.keeper_cap_spent?.(s.keeper_id) === true),
          drill: b?.drill === true,
          terminal_required: p.terminal_required === true,
          box_s: Math.max(0, ...items.map((i) => (typeof i.time_box_s === "number" ? i.time_box_s : 0))),
          not_after_ms: times(st).not_after,
          last_modified_ms: ctx.last_modified_ms,
          signers: st.signers,
          confirmations: ctx.confirmations,
          ...(ctx.held_until_ms !== undefined ? { held_until_ms: ctx.held_until_ms } : {}),
          cancelled: ctx.cancelled,
          live_act: ctx.live_act,
          now: ctx.now,
        },
        ctx.roster,
      );
      st.quorum = q;
      if (q.outcome === "met") return null;
      return q.outcome === "refused" ? refuse(q.why) : q;
    },
  },
]);

export type ActJudgement =
  | { readonly outcome: "refused"; readonly check: number; readonly why: RefusalCode; readonly act_hash: string | null }
  | {
      readonly outcome: "pending_quorum" | "held";
      readonly until_ms: number;
      /** A held act's hold row length (hold.ts restarts it from a late notice); absent while pending. */
      readonly hold_s?: number;
      readonly act_hash: string;
      /** Persist each signer's `counter` as this act's `counted` for its next judgement. */
      readonly signers: readonly CountedSig[];
    }
  | {
      readonly outcome: "passed";
      readonly act_hash: string;
      readonly request: ActRequest;
      readonly signers: readonly CountedSig[];
      readonly keepers: readonly string[];
      readonly bridge: boolean;
      readonly solo: boolean;
      /** Check 8's solo hold (0: none): the act runs only through hold.ts's record and gate. */
      readonly hold_s: number;
      /** Always MATCHES_SUGGESTION (suggest.ts); every accepted ledger entry carries it. */
      readonly matches_suggestion: boolean;
    };

/** Runs checks 1 to 8 over one stored act request. */
export function judgeAct(ctx: ActContext, checks: readonly ActCheck[] = ACT_CHECKS): ActJudgement {
  const parsed = parseActRequest(ctx.stored);
  const request = parsed.ok ? parsed.value : null;
  const st: State = { request, hash: request === null ? null : actHash(request.body_c14n), signers: [], quorum: null };
  for (const c of checks) {
    const stop = c.run(ctx, st);
    if (stop === null) continue;
    if (stop.outcome === "refused") return { outcome: "refused", check: c.n, why: stop.why, act_hash: st.hash };
    const h = st.hash as string;
    if (stop.outcome === "held") {
      return { outcome: "held", until_ms: stop.until_ms, hold_s: stop.hold_s, act_hash: h, signers: st.signers };
    }
    return { outcome: stop.outcome, until_ms: stop.until_ms, act_hash: h, signers: st.signers };
  }
  const q = st.quorum;
  if (request === null || st.hash === null || q === null || q.outcome !== "met") {
    throw new RangeError("the checks ran without parsing and counting the request");
  }
  return {
    outcome: "passed",
    act_hash: st.hash,
    request,
    signers: st.signers,
    keepers: q.keepers,
    bridge: q.bridge,
    solo: q.solo,
    hold_s: q.hold_s,
    matches_suggestion: MATCHES_SUGGESTION,
  };
}
