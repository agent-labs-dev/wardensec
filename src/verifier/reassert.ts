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
// is written, and the box is never extended. Expired items are the revert engine's (revert.ts), which still checks for
// foreign changes first (D30).
//
// **Three rounds per item.** A round is the calls one sweep sends for one item, and it counts once however it ends: put
// back, refused, or never answered. An unanswered call is given its propagation window, then its effect is read: in
// place settles the round as `reasserted`; undone starts the next one. A call that was never sent (no session, no time,
// a prior that did not read) counts for nothing. After three rounds the writes stop: `held_contested` once, and a page.
// The item is still read to the end of its box, and each step found undone after that pages once (`LeftUndone`).
//
// **A hold that cannot be read.** A step that did not read stops every write on its item, never the losses the other
// steps show. After HOLD_UNREAD_MS without one full read, `HoldUnread` pages once; a full read ends the episode.
//
// **An isolated instance.** What someone changed around it and Warden did not put back is a `held_contested` entry with
// a closed outcome (defend/words.ts HOLD_LOST_WORDS), once per item and outcome, which pages; unlike the bare
// entry it does not end re-assertion:
// - `IsolationGroupOpened`: the VPC's shared group was opened or replaced. The trail is searched by the host, so it
//   never names who did. A group that cannot be sealed as signed is left alone and counts against no host; the steps
//   that do not need it are still put back.
// - `InterfaceAdded`: an interface attached since the isolation. No signed step names it, so it is never written to.
// - `LeftUndone`, once per step: undone where only the organization's policies hold, after the writes stopped or while
//   the rest of the host did not read; or by someone never fought before a later write by someone else.
// These are looked for in both hold modes. Each of the host's steps is judged by the writes that can undo that step, so
// a change someone allowed made to one says nothing of another.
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
import type { HOLD_LOST_WORDS } from "../defend/words.js";
import { type HeldPolicy, heldPolicyOf } from "./actions/held-docs.js";
import type { DefendFinding } from "./actions/table.js";
import { handOf } from "./hands/routed.js";
import type { Undoer } from "./judge/never-fought.js";
import type { DefendEntry } from "./ledger.js";
import {
  type CallDraft,
  type Hands,
  type ItemView,
  itemViews,
  type ReconcileContext,
  runForward,
  windowOf,
} from "./reconcile.js";

type Obj = { readonly [key: string]: Json };

/** After this many re-assertion rounds on one item, it is `held_contested` and its writes stop. */
export const MAX_REASSERTIONS = 3;
/** A held item not read in full for this long pages once. */
export const HOLD_UNREAD_MS = 10 * 60_000;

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
   * an `unnamed` undo is foreign: it raises DEFEND_HOLD_UNDONE and is put back (principle 6). Given `of`, only writes
   * that can undo that step on that host count, and `earlier` says someone `stands` accepts made one, or may have,
   * before or without a newer one that is certainly theirs.
   */
  readonly undoneBy: (
    act_hash: string,
    item: number,
    since: Date,
    stands?: (u: Undoer) => boolean,
    of?: { readonly step: CallDraft; readonly host: string },
  ) => Promise<Undoer | "unknown" | "unnamed" | "earlier">;
  /** judge/protected.ts `neverFought` over the signed identities, for an undo of this act. */
  readonly neverFought: (u: Undoer, act_hash: string, item: number) => boolean;
  /** Organization-protected holds still check their fixed documents. */
  readonly reassertItem?: (act_hash: string, item: number) => boolean;
  /** When each item was last read in full, and since when it has not been; the warm process's. */
  readonly memo: Map<string, number>;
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
  /** Items (`<act12>.<item>`) put back only once the adopted release runs, so each pages. */
  readonly deferred: readonly string[];
  /** The act of each item re-assertion stopped on in this sweep, marked `held_contested`: each pages. */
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

const GONE = /^(InvalidInstanceID\.(NotFound|Malformed)|NoSuchEntity|TargetIdentityMissing)$/;

/** The undone forward steps, oldest first, and whether any did not read; `gone` once the target is. */
async function undoneSteps(
  ctx: ReassertContext,
  v: ItemView,
): Promise<{ readonly undone: CallDraft[]; readonly unread: boolean } | "gone"> {
  const undone: CallDraft[] = [];
  let unread = false;
  for (const d of v.forward) {
    const first = v.fwd.get(d.step)?.first as Obj;
    try {
      if ((await ctx.hands.observe(v.act_hash, first)) === "effect") continue;
    } catch (e) {
      const { code, outcome } = (e ?? {}) as { code?: unknown; outcome?: unknown };
      if (GONE.test(String(code ?? outcome))) return "gone";
      if (outcome === "FenceMismatch") {
        await ctx.ledger.append({
          kind: "read_back_failed",
          act_hash: v.act_hash,
          call: { ...withoutPrior(first), outcome: "FenceMismatch" },
        });
      }
      unread = true;
      continue;
    }
    // The same signed step, with the prior its first intent recorded (the revert restores the original state).
    undone.push(Object.hasOwn(first, "recorded_prior") ? { ...d, recorded_prior: first.recorded_prior as Json } : d);
  }
  return { undone, unread };
}

type Loss = keyof typeof HOLD_LOST_WORDS;
/** Whose an undo is, and the identity its event named. */
interface Verdict {
  readonly by: "foreign" | "stands" | "earlier" | "unknown";
  readonly named: Undoer | null;
}
/** The steps that hold only with the VPC's shared group as signed. */
const GROUP_OPS: readonly string[] = ["prepare_isolation_group", "isolate_enis"];
/** What each step's hand requires in place before it writes. */
const NEEDS: Readonly<Record<string, readonly string[]>> = {
  isolate_enis: ["prepare_isolation_group", "tag_instance"],
  disable_metadata: ["tag_instance"],
};

/** The hands a re-assertion writes with: they tell the isolation hand that the ledger read this hold back once. */
function reassertHands(ctx: ReassertContext, v: ItemView): Hands {
  if (v.verified !== true) return ctx.hands;
  const call: Hands["call"] = (h, c, until) =>
    ctx.hands.call(h, c.op === "isolate_enis" ? { ...c, read_back_ok: true } : c, until);
  return { ...ctx.hands, call };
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

/** What the ledger says of one item's re-assertions. */
interface History {
  /** Rounds that sent a call: each counts once, however it ended. */
  tries: number;
  /** Three rounds did not hold it: nothing is written again. */
  done: boolean;
  /** When each step was last put back. */
  readonly since: Map<number, number>;
  /** When `HoldUnread` last paged. */
  unreadAt: number;
  /** The round not settled yet: its steps, its last call, and since when that call has had no answer. */
  round?: { readonly steps: Set<number>; readonly call: Obj; readonly open: number | null };
}

/** Every item's history, and the pages already written: one per item, step or outcome until it is put back. */
function replay(entries: readonly DefendEntry[]): {
  readonly of: (key: string) => History;
  readonly paged: Set<string>;
} {
  const items = new Map<string, History>();
  const of = (key: string): History => {
    const it = items.get(key) ?? { tries: 0, done: false, since: new Map(), unreadAt: Number.NEGATIVE_INFINITY };
    items.set(key, it);
    return it;
  };
  const paged = new Set<string>();
  const applied = new Set<string>();
  for (const e of entries) {
    const c = e.call as Obj | undefined;
    if (typeof e.act_hash !== "string" || c === undefined) continue;
    const key = `${e.act_hash}/${String(c.item)}`;
    const step = Number(c.step);
    const it = of(key);
    const at = Date.parse(String(e.at));
    // A forward step already applied is only sent again by a re-assertion.
    const op = `${key}/${step}/${String(c.op)}`;
    const again = applied.has(op);
    if (e.kind === "intent" && again) {
      let steps = it.round?.steps;
      if (steps === undefined || it.round?.open !== null || steps.has(step)) {
        it.tries++;
        steps = new Set();
      }
      it.round = { steps: steps.add(step), call: withoutPrior(c), open: at };
    } else if (e.kind === "applied") {
      applied.add(op);
      if (!again) continue;
      it.since.set(step, at);
      if (it.round !== undefined) it.round = { ...it.round, open: null };
      // Back in place: another undo is a new loss.
      paged.delete(`${key}/${step}/LeftUndone`);
      if (c.op === "prepare_isolation_group") paged.delete(`${key}/IsolationGroupOpened`);
    } else if (e.kind === "step_failed" && again) {
      delete it.round;
    } else if (e.kind === "reasserted") {
      it.since.set(step, at);
      delete it.round;
    } else if (e.kind === "held_contested") {
      if (c.outcome === "HoldUnread") it.unreadAt = at;
      else if (c.outcome === "InterfaceAdded" || c.outcome === "IsolationGroupOpened") paged.add(`${key}/${c.outcome}`);
      else {
        // The bare entry ends the writes, and tells of the step they ended on.
        it.done ||= c.outcome !== "LeftUndone";
        paged.add(`${key}/${step}/LeftUndone`);
      }
    } else if (e.kind === "policy_tampered") paged.add(`${key}/${step}`);
  }
  return { of, paged };
}

/** Sweep step: puts back every live effect someone undid, at most three times per item. */
export async function reassertLive(ctx: ReassertContext, entries: readonly DefendEntry[]): Promise<ReassertReport> {
  let checked = 0;
  let reasserted = 0;
  let spared = 0;
  let waiting = 0;
  const findings: ReassertReport["findings"][number][] = [];
  const contested: string[] = [];
  const deferred: string[] = [];
  const tampered: ReassertReport["tampered"][number][] = [];
  const report = (stopped: boolean): ReassertReport =>
    Object.freeze({
      checked,
      reasserted,
      spared,
      waiting,
      findings: Object.freeze(findings),
      contested: Object.freeze(contested),
      deferred: Object.freeze(deferred),
      tampered: Object.freeze(tampered),
      stopped,
    });
  const { of, paged } = replay(entries);
  // Every fixed policy is read once per sweep.
  const docs = new Map<string, "match" | "mismatch">();
  const active = ctx.ledger.state.active;
  for (const v of itemViews(entries, new Set(active.keys()))) {
    const expiry = Date.parse(active.get(`${v.act_hash.slice(0, 12)}.${v.item}`)?.expires_at ?? "");
    // A listener change never overwrites an operator's subsequent policy change.
    if (v.forward.some(({ op }) => op === "set_listener_policy" || op === "isolate_task_rules")) continue;
    // Inside the box, fully applied, not being reverted or compensated, and not given up on.
    if (!Number.isFinite(expiry) || ctx.now() >= expiry) continue;
    if (v.broken || v.cleanupFailed || v.revertStarted || !complete(v)) continue;
    const key = `${v.act_hash}/${v.item}`;
    const it = of(key);
    const append = async (kind: "held_contested" | "reasserted" | "policy_tampered", call: Obj): Promise<boolean> =>
      (await ctx.ledger.append({ kind, act_hash: v.act_hash, call })).ok;
    const first = (d: CallDraft): Obj => withoutPrior(v.fwd.get(d.step)?.first ?? (d as unknown as Obj));
    const eni = v.forward.find(({ op }) => op === "isolate_enis");
    const isolate = eni && v.fwd.get(eni.step)?.first;
    checked++;
    const changed = await changedPolicies(ctx, v, docs);
    for (const c of changed) {
      if (paged.has(`${key}/${c.step}`)) continue;
      if (!(await append("policy_tampered", first(v.forward[c.step] as CallDraft)))) return report(true);
      tampered.push({ act_hash: v.act_hash, item: v.item, step: c.step, policy: c.policy });
    }
    if (changed.length > 0) continue;
    // Only an isolated instance is read for losses where the organization's policies hold.
    const org = ctx.reassertItem?.(v.act_hash, v.item) === false;
    if (org && isolate === undefined) continue;
    const read = await undoneSteps(ctx, v);
    if (read === "gone") {
      ctx.memo.delete(`${key}/unread`);
      waiting++;
      continue;
    }
    const { undone } = read;
    const around =
      isolate && ctx.hands.isolation ? await ctx.hands.isolation(v.act_hash, isolate).catch(() => null) : "held";
    const unread = read.unread || around === null;
    if (!unread) {
      ctx.memo.set(`${key}/read`, ctx.now());
      ctx.memo.delete(`${key}/unread`);
    } else {
      const from = ctx.memo.get(`${key}/unread`) ?? ctx.now();
      ctx.memo.set(`${key}/unread`, from);
      const told = it.unreadAt > (ctx.memo.get(`${key}/read`) ?? Number.NEGATIVE_INFINITY);
      if (!told && ctx.now() - from >= HOLD_UNREAD_MS) {
        const call = { ...first(v.forward[0] as CallDraft), outcome: "HoldUnread" satisfies Loss };
        if (!(await append("held_contested", call))) return report(true);
      }
    }
    const lost = around === "lost";
    const opened = lost || undone.some(({ op }) => op === "prepare_isolation_group");
    // An interface reads as added only while the signed ones hold: a moved one is not a new one.
    const added = around === "added" && !undone.some(({ op }) => op === "tag_instance" || GROUP_OPS.includes(op));
    if (undone.length === 0 && !opened && !added) {
      if (unread) waiting++;
      else if (it.round !== undefined) {
        // The last round's calls landed, whatever their answers said.
        if (!(await append("reasserted", it.round.call))) return report(true);
        reasserted++;
      }
      continue;
    }

    // Who undid each step: an isolated host's own steps are told apart in the trail, anything else by the target.
    const kubernetes = v.forward.some(({ op }) => handOf(op) === "kube");
    const host = /:instance\/(i-[0-9a-f]+)$/.exec(
      v.forward.find(({ op }) => op === "tag_instance")?.resource_arn ?? "",
    )?.[1];
    const spares = (u: Undoer): boolean => ctx.neverFought(u, v.act_hash, v.item);
    const asked = new Map<number | null, Verdict>();
    const verdict = async (d: CallDraft | null): Promise<Verdict> => {
      const step = d !== null && host !== undefined && d.op !== "prepare_isolation_group" ? d : null;
      let r = asked.get(step?.step ?? null);
      if (r !== undefined) return r;
      const since = (step === null ? Math.max(...it.since.values()) : it.since.get(step.step)) ?? -1;
      // CloudTrail cannot attribute Kubernetes writes: drift is reported, and an administrator is never counteracted.
      const from = new Date(Math.max(since, v.accepted_ms));
      const about = step === null || host === undefined ? undefined : { step, host };
      const who = kubernetes
        ? "unnamed"
        : await ctx.undoneBy(v.act_hash, v.item, from, about && spares, about).catch(() => "unknown" as const);
      if (typeof who === "string") r = { by: who === "unnamed" ? "foreign" : who, named: null };
      else r = { by: spares(who) ? "stands" : "foreign", named: who };
      asked.set(step?.step ?? null, r);
      return r;
    };

    const readOnly = it.done || org || unread;
    const todo: CallDraft[] = [];
    const losses: { readonly key: string; readonly call: Obj; readonly outcome: Loss }[] = [];
    const lose = (outcome: Loss, call: Obj, k = key): void => {
      losses.push({ key: `${k}/${outcome}`, call: withoutPrior(call), outcome });
    };
    for (const d of undone) {
      const { by } = await verdict(d);
      // A step goes back only once what it stands on is in place, or goes back before it.
      const ready = (NEEDS[d.op] ?? []).every(
        (op) => !undone.some((u) => u.op === op) || todo.some((u) => u.op === op),
      );
      const mine = by === "foreign" && ready && !(lost && GROUP_OPS.includes(d.op));
      if (mine) todo.push(d);
      if (kubernetes || (opened && GROUP_OPS.includes(d.op))) continue;
      if (by === "earlier" || (by === "foreign" && (readOnly || !mine)))
        lose("LeftUndone", first(d), `${key}/${d.step}`);
    }
    if (isolate !== undefined && opened) {
      await verdict(null);
      if (readOnly || !todo.some(({ op }) => op === "prepare_isolation_group")) lose("IsolationGroupOpened", isolate);
    }
    if (isolate !== undefined && added && (await verdict(null)).by !== "stands") lose("InterfaceAdded", isolate);
    const verdicts = [...asked.values()];
    if (verdicts.some(({ by }) => by === "stands" || by === "earlier")) spared++;
    let waits = unread || verdicts.some(({ by }) => by === "unknown");
    const fresh = losses.filter((l) => !paged.has(l.key));
    for (const { call, outcome } of fresh)
      if (!(await append("held_contested", { ...call, outcome }))) return report(true);
    const foreign = verdicts.find(({ by }) => by === "foreign");
    if (it.done ? fresh.length > 0 : losses.length > 0 || foreign !== undefined) {
      // The newest write on the host says nothing about who opened the group every isolated host shares.
      const named = opened ? null : verdicts.find((x) => x.by === "foreign" && x.named !== null)?.named;
      findings.push({
        code: "DEFEND_HOLD_UNDONE",
        act_hash: v.act_hash,
        item: v.item,
        principal_arn: named?.arn ?? UNNAMED,
        unique_id: named?.unique_id ?? UNNAMED,
      });
    }
    const next = todo[0];
    if (!kubernetes && !readOnly && next !== undefined) {
      const { round } = it;
      const resumed = round?.open === null && !todo.some((d) => round.steps.has(d.step));
      if (round !== undefined && round.open !== null && ctx.now() - round.open < windowOf(round.call)) {
        waits = true; // its last call may still land
      } else if (it.tries >= MAX_REASSERTIONS && !resumed) {
        if (!(await append("held_contested", first(next)))) return report(true);
        contested.push(v.act_hash);
      } else {
        let call: Obj | null = null;
        const writes = { ...ctx, hands: reassertHands(ctx, v) };
        for (const draft of todo) {
          const run = await runForward(writes, v, draft, true);
          if (run.result === "deferred") deferred.push(`${v.act_hash.slice(0, 12)}.${v.item}`);
          call = run.result === "done" && run.call !== null ? withoutPrior(run.call) : null;
          if (call === null) break;
        }
        if (ctx.ledger.stopped) return report(true);
        if (call === null) waits = true;
        else {
          if (!(await append("reasserted", call))) return report(true);
          reasserted++;
        }
      }
    }
    if (waits) waiting++;
  }
  return report(false);
}
