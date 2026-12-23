// Hold modes and re-assertion.
//
// **Hold modes.** `defend.enable` (or genesis) carries one hold mode per account in scope. `organisation`: the guard
// walk runs before every act and firing, and a path without the signed Defend-Hold and STS policies is `guard_absent`
// (`DEFEND_GUARD_ABSENT`, critical). `account`: no walk; every plan carries the re-assertion line. An account with no
// hold mode is not in scope.
//
// **Re-assertion** (both modes). Each sweep, for every live item inside its box whose forward steps are all applied,
// each forward step's effect is read in `observe` mode. When an effect is undone, the undoing principal is named from
// the event by AWS-written facts (the session issuer's unique id, the user's, or the root ARN). An undo by the root
// user, the act role, `Wardensec-Deploy`, a role that may use it, or a signed break-glass identity stands: it is never
// fought (judge/protected.ts). Any other undo raises `DEFEND_HOLD_UNDONE` (critical, naming the principal's ARN and
// unique id) and the **same** signed forward step is re-applied, write-ahead, with a fresh credential minted exactly as
// the original (reconcile.ts `runStep`), keeping the prior the first intent recorded so the revert at box end restores
// the original state; then a `reasserted` entry. Only undone steps are re-applied; nothing the signed body did not name
// is written, and the box is never extended. After three re-assertions on one act it stops: `held_contested` once, and
// a page. Expired items are the revert engine's (revert.ts), which still checks for foreign changes first (D30).
//
// **The fixed policies** (account mode). DenyAll, DenyAllBoundary and the perimeter are customer-managed, and in an
// account held by re-assertion nothing refuses a new default version of one. Each sweep, before an item's effects are
// read, the live default version of every fixed policy its forward steps put on the principal is read in `observe`
// mode and compared with the template's document (actions/held-docs.ts). A mismatch is a `policy_tampered` entry, once
// per act, item and step, which pages (DEFEND_POLICY_TAMPERED, critical); that item is not re-asserted, since putting
// a changed policy back would not hold anything. A policy that could not be read is not a mismatch: the item goes on.
//
// The event record is attacker-influenced JSON: it is parsed strictly, and only AWS-written fields are read from it.

import type { HoldMode } from "../authority/kernel/genesiscarry.js";
import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { type HeldPolicy, heldPolicyOf } from "./actions/held-docs.js";
import type { DefendFinding } from "./actions/table.js";
import { handOf } from "./hands/routed.js";
import type { Undoer } from "./judge/never-fought.js";
import type { DefendEntry } from "./ledger.js";
import { type CallDraft, type ItemView, itemViews, type ReconcileContext, runForward } from "./reconcile.js";

type Obj = { readonly [key: string]: Json };

/** After this many re-assertions on one act, it is `held_contested` and re-assertion stops. */
export const MAX_REASSERTIONS = 3;

// ---- hold modes -------------------------------------------------------------------------------------------------

/** The signed hold field: one per account in scope (authority/kernel/genesiscarry.ts). */
export type { HoldMode };

/** The line every plan in hold mode `account` carries. */
export const REASSERTION_LINE =
  "Held by re-assertion, with no organization policy to refuse an undo: someone with IAM rights in this account can undo this until CloudTrail shows who did, usually within 5 minutes and at most 15; each undo pages and Warden puts it back. A change to the policies Warden attaches, or to the function that writes its deny policies, pages for a person to restore; Warden does not put that back.";

/** The signed hold mode of one account; null when the account is not in scope. */
export function holdFor(holds: readonly HoldMode[], account: string): HoldMode | null {
  return holds.find((h) => h.account_id === account) ?? null;
}

/** The plan's hold line for an account: the re-assertion line in mode `account`, none in mode `organisation`. */
export function planHoldLine(hold: HoldMode): string | null {
  return hold.mode === "account" ? REASSERTION_LINE : null;
}

/** One level of `ListParents` to the root with `ListPoliciesForTarget` at it; the account first, the root last. */
export interface GuardLevel {
  readonly target_id: string;
  readonly policy_ids: readonly string[];
}

const ROOT_ID = /^r-[0-9a-z]{4,32}$/;

/**
 * The guard before an act or firing. Mode `account`: `not_walked` (no walk at all). Mode `organisation`: `pass` only
 * when the path runs from the account to an `r-` root and carries the signed Defend-Hold and STS policies; anything
 * else, an unread path included, is `guard_absent`.
 */
export function guardVerdict(
  hold: HoldMode,
  path: readonly GuardLevel[] | null,
): "pass" | "guard_absent" | "not_walked" {
  if (hold.mode === "account") return "not_walked";
  if (path === null || path.length === 0) return "guard_absent";
  if (path[0]?.target_id !== hold.account_id || !ROOT_ID.test(path[path.length - 1]?.target_id ?? "")) {
    return "guard_absent";
  }
  const ids = new Set(path.flatMap((l) => l.policy_ids));
  return ids.has(hold.policy_ids.hold) && ids.has(hold.policy_ids.sts) ? "pass" : "guard_absent";
}

// ---- who undid it -----------------------------------------------------------------------------------------------

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const ROOT_ARN = /^arn:aws(-[a-z]+)*:iam::([0-9]{12}):root$/;
const UNIQUE_ID = /^A[A-Z0-9]{15,127}$/;

/**
 * The principal that made one CloudTrail event, from fields AWS writes: an assumed role by its session issuer's ARN
 * and unique id, an IAM user by its ARN and unique id, a federated user (sts:GetFederationToken) by the IAM user that
 * issued it, the root user by its ARN (unique id: the account). Null when the record is unreadable or names none of
 * these; every never-fought identity is one of them, so a delivered event this cannot name is foreign (`unnamed`).
 */
export function undoerOf(cloudTrailEvent: string): Undoer | null {
  const r = parseStrict(cloudTrailEvent);
  if (!r.ok || !isObj(r.value)) return null;
  const ui = r.value.userIdentity;
  if (!isObj(ui)) return null;
  if (ui.type === "Root" && typeof ui.arn === "string") {
    const m = ROOT_ARN.exec(ui.arn);
    return m === null ? null : { arn: ui.arn, unique_id: m[2] as string };
  }
  if (ui.type === "IAMUser" && typeof ui.arn === "string" && typeof ui.principalId === "string") {
    return UNIQUE_ID.test(ui.principalId) ? { arn: ui.arn, unique_id: ui.principalId } : null;
  }
  if (ui.type === "AssumedRole" && isObj(ui.sessionContext) && isObj(ui.sessionContext.sessionIssuer)) {
    const s = ui.sessionContext.sessionIssuer;
    if (s.type !== "Role" || typeof s.arn !== "string" || typeof s.principalId !== "string") return null;
    return UNIQUE_ID.test(s.principalId) ? { arn: s.arn, unique_id: s.principalId } : null;
  }
  // A federation token's session: the IAM user that called sts:GetFederationToken is who acts.
  if (ui.type === "FederatedUser" && isObj(ui.sessionContext) && isObj(ui.sessionContext.sessionIssuer)) {
    const s = ui.sessionContext.sessionIssuer;
    if (s.type !== "IAMUser" || typeof s.arn !== "string" || typeof s.principalId !== "string") return null;
    return UNIQUE_ID.test(s.principalId) ? { arn: s.arn, unique_id: s.principalId } : null;
  }
  return null;
}

// ---- re-assertion -----------------------------------------------------------------------------------------------

export interface ReassertContext extends ReconcileContext {
  /**
   * The newest write on the item's target since `since`, by its principal (`undoerOf` over the delivered event, or
   * LookupEvents when the bus has not delivered it); `unknown` when no event has been delivered yet; `unnamed` when
   * one has and `undoerOf` names no principal in it. Every never-fought identity is named from AWS-written fields, so
   * an `unnamed` undo is foreign: it raises DEFEND_HOLD_UNDONE and is put back (principle 6).
   */
  readonly undoneBy: (act_hash: string, item: number, since: Date) => Promise<Undoer | "unknown" | "unnamed">;
  /** judge/protected.ts `neverFought` over the signed identities, for an undo of this act. */
  readonly neverFought: (u: Undoer, act_hash: string, item: number) => boolean;
  /** Organization-protected holds still check their fixed documents. */
  readonly reassertItem?: (act_hash: string, item: number) => boolean;
}

/** What a finding says for an undoer the event did not name: a fixed word, never text from the event. */
export const UNNAMED = "unnamed";

export type ReassertFinding = Extract<DefendFinding, "DEFEND_HOLD_UNDONE">;

export interface ReassertReport {
  readonly checked: number;
  readonly reasserted: number;
  /** Undone by an identity that is never fought: left as it is. */
  readonly spared: number;
  /** An undo whose principal or effect could not be read yet, or a re-assertion that did not finish. */
  readonly waiting: number;
  readonly findings: readonly {
    readonly code: ReassertFinding;
    readonly act_hash: string;
    readonly item: number;
    readonly principal_arn: string;
    readonly unique_id: string;
  }[];
  /** Acts marked `held_contested` in this sweep: each pages. */
  readonly contested: readonly string[];
  /** Fixed policies found changed in this sweep, each recorded `policy_tampered` once: each pages. */
  readonly tampered: readonly {
    readonly act_hash: string;
    readonly item: number;
    readonly step: number;
    readonly policy: HeldPolicy;
  }[];
  readonly stopped: boolean;
}

function withoutPrior(c: Obj): Obj {
  const { recorded_prior: _p, ...rest } = c;
  return rest;
}

const complete = (v: ItemView): boolean => v.forward.every((d) => v.fwd.get(d.step)?.state === "applied");

/** The undone forward steps, oldest first; "gone" or null when the target is gone or a read failed. */
async function undoneSteps(ctx: ReassertContext, v: ItemView): Promise<CallDraft[] | null> {
  const out: CallDraft[] = [];
  for (const d of v.forward) {
    const first = v.fwd.get(d.step)?.first;
    if (first === undefined) return null;
    try {
      if ((await ctx.hands.observe(v.act_hash, first)) === "effect") continue;
    } catch (e) {
      if ((e as { outcome?: unknown } | null)?.outcome === "FenceMismatch") {
        await ctx.ledger.append({
          kind: "read_back_failed",
          act_hash: v.act_hash,
          call: { ...withoutPrior(first), outcome: "FenceMismatch" },
        });
      }
      return null; // unreadable or gone: never re-applied on a read that failed
    }
    // The same signed step, with the prior its first intent recorded (the revert restores the original state).
    out.push(Object.hasOwn(first, "recorded_prior") ? { ...d, recorded_prior: first.recorded_prior as Json } : d);
  }
  return out;
}

/** The forward steps whose fixed policy reads as changed; one read per policy per sweep, through `docs`. */
async function changedPolicies(
  ctx: ReassertContext,
  v: ItemView,
  docs: Map<string, "match" | "mismatch">,
): Promise<{ readonly step: number; readonly policy: HeldPolicy }[]> {
  const read = ctx.hands.heldDocument;
  if (read === undefined) return [];
  const out: { step: number; policy: HeldPolicy }[] = [];
  for (const d of v.forward) {
    const held = heldPolicyOf(d as unknown as Obj);
    if (held === null) continue;
    let r = docs.get(held.arn) ?? null;
    if (r === null) {
      r = await read.call(ctx.hands, v.act_hash, d as unknown as Obj).catch(() => null);
      if (r !== null) docs.set(held.arn, r);
    }
    if (r === "mismatch") out.push({ step: d.step, policy: held.policy });
  }
  return out;
}

/** Sweep step: puts back every live effect someone undid, at most three times per act. */
export async function reassertLive(ctx: ReassertContext, entries: readonly DefendEntry[]): Promise<ReassertReport> {
  let checked = 0;
  let reasserted = 0;
  let spared = 0;
  let waiting = 0;
  const findings: ReassertReport["findings"][number][] = [];
  const contested: string[] = [];
  const tampered: ReassertReport["tampered"][number][] = [];
  const report = (stopped: boolean): ReassertReport =>
    Object.freeze({
      checked,
      reasserted,
      spared,
      waiting,
      findings: Object.freeze(findings),
      contested: Object.freeze(contested),
      tampered: Object.freeze(tampered),
      stopped,
    });

  // Re-assertions per act: each `reasserted`, and each re-assertion whose call answered an error (a `step_failed` on a
  // forward step already applied). A failed re-assertion counts toward the cap, so a thief who makes the re-apply fail
  // (a deleted policy, full slots) reaches `held_contested` and a page; the item itself stays live to its box end.
  const counts = new Map<string, number>();
  const lastAt = new Map<string, number>();
  const done = new Set<string>();
  const appliedSteps = new Set<string>();
  // A changed fixed policy pages once per act, item and step; every policy is read once per sweep.
  const paged = new Set<string>();
  const docs = new Map<string, "match" | "mismatch">();
  for (const e of entries) {
    const h = e.act_hash;
    if (typeof h !== "string") continue;
    const c = e.call as Obj | undefined;
    if ((e.kind === "applied" || e.kind === "step_failed") && c !== undefined) {
      const key = `${h}/${String(c.item)}/${String(c.step)}/${String(c.op)}`;
      if (e.kind === "applied") appliedSteps.add(key);
      else if (appliedSteps.has(key)) {
        counts.set(h, (counts.get(h) ?? 0) + 1);
        lastAt.set(`${h}/${String(c.item)}`, Date.parse(String(e.at)));
      }
    }
    if (e.kind === "reasserted") {
      counts.set(h, (counts.get(h) ?? 0) + 1);
      const c = e.call as Obj | undefined;
      lastAt.set(`${h}/${String(c?.item)}`, Date.parse(String(e.at)));
    }
    if (e.kind === "held_contested") done.add(h);
    if (e.kind === "policy_tampered" && c !== undefined) paged.add(`${h}/${String(c.item)}/${String(c.step)}`);
  }

  const active = ctx.ledger.state.active;
  for (const v of itemViews(entries, new Set(active.keys()))) {
    const expiry = Date.parse(active.get(`${v.act_hash.slice(0, 12)}.${v.item}`)?.expires_at ?? "");
    // A listener change never overwrites an operator's subsequent policy change.
    if (v.forward.some(({ op }) => op === "set_listener_policy" || op === "isolate_task_rules")) continue;
    // Inside the box, fully applied, not being reverted or compensated, and not given up on.
    if (!Number.isFinite(expiry) || ctx.now() >= expiry) continue;
    if (v.failed || v.cleanupFailed || v.revertStarted || !complete(v) || done.has(v.act_hash)) continue;
    checked++;
    const changed = await changedPolicies(ctx, v, docs);
    if (changed.length > 0) {
      for (const c of changed) {
        const key = `${v.act_hash}/${v.item}/${c.step}`;
        const first = v.fwd.get(c.step)?.first;
        if (paged.has(key) || first === undefined) continue;
        const r = await ctx.ledger.append({ kind: "policy_tampered", act_hash: v.act_hash, call: withoutPrior(first) });
        if (!r.ok) return report(true);
        paged.add(key);
        tampered.push({ act_hash: v.act_hash, item: v.item, step: c.step, policy: c.policy });
      }
      continue;
    }
    if (ctx.reassertItem && !ctx.reassertItem(v.act_hash, v.item)) continue;
    const undone = await undoneSteps(ctx, v);
    if (undone === null) {
      waiting++;
      continue;
    }
    if (undone.length === 0) continue;
    const since = lastAt.get(`${v.act_hash}/${v.item}`) ?? v.accepted_ms;
    // CloudTrail cannot attribute Kubernetes writes. Report drift without counteracting a cluster administrator.
    const kubernetes = v.forward.some(({ op }) => handOf(op) === "kube");
    const who = kubernetes
      ? "unnamed"
      : await ctx.undoneBy(v.act_hash, v.item, new Date(since)).catch(() => "unknown" as const);
    if (who === "unknown") {
      waiting++;
      continue;
    }
    if (who !== "unnamed" && ctx.neverFought(who, v.act_hash, v.item)) {
      spared++;
      continue;
    }
    findings.push({
      code: "DEFEND_HOLD_UNDONE",
      act_hash: v.act_hash,
      item: v.item,
      principal_arn: who === "unnamed" ? UNNAMED : who.arn,
      unique_id: who === "unnamed" ? UNNAMED : who.unique_id,
    });
    if (kubernetes) continue;
    const last = v.last ?? v.fwd.get(v.forward[0]?.step ?? 0)?.first ?? null;
    if ((counts.get(v.act_hash) ?? 0) >= MAX_REASSERTIONS) {
      if (last === null) continue;
      const r = await ctx.ledger.append({ kind: "held_contested", act_hash: v.act_hash, call: withoutPrior(last) });
      if (!r.ok) return report(true);
      done.add(v.act_hash);
      contested.push(v.act_hash);
      continue;
    }
    let call: Obj | null = null;
    let finished = true;
    for (const draft of undone) {
      const run = await runForward(ctx, v, draft, true);
      if (run.call !== null) call = withoutPrior(run.call);
      if (run.result !== "done") {
        finished = false;
        break;
      }
    }
    if (ctx.ledger.stopped) return report(true);
    if (!finished || call === null) {
      waiting++;
      continue;
    }
    const r = await ctx.ledger.append({ kind: "reasserted", act_hash: v.act_hash, call });
    if (!r.ok) return report(true);
    counts.set(v.act_hash, (counts.get(v.act_hash) ?? 0) + 1);
    reasserted++;
  }
  return report(false);
}
