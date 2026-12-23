import { holdSeconds } from "../../authority/kernel/classes.js";
import { defendOn } from "../../authority/kernel/defend-on.js";
import type { DefendOrderView, FoldState } from "../../authority/kernel/fold.js";
import type { ManagedOrder } from "../../authority/kernel/kinds/order.js";
import type { ProofOrderView, ProofRecords } from "../../authority/kernel/kinds/proof.js";
import { canonicalJson } from "../statement.js";
import { type Refusal, refusal } from "./refusals.js";
import { escapes, type Rendered } from "./render.js";
import { scriptCounts } from "./script.js";

// Before the drill makes anything it reads the install and refuses, by name, every state in which its result would be
// wrong or its decoys could crowd out real events. Every refusal found is returned at once, so one pass says all that
// must change. The order gate is the run-plan rule: the drill launches only under an applied, unended order whose
// three hashes, and every other field, equal what it is about to launch.

/** The fresh-key and fresh-identity orders: the two the drill's decoys trigger, and the only ones it relies on. */
export const DRILL_TEMPLATES = Object.freeze(["T1-fresh-key", "T2-fresh-identity"] as const);
/** The creator history is fresh for six hours (rules/clauses/creation-history-record.ts `freshGeneration`). */
export const CREATOR_HISTORY_MAX_AGE_S = 6 * 3600;
/** Activations a drill may use in one hour: its 25 decoys, and 6 kept for real events. */
export const ACTIVATIONS_NEEDED = 31;
export const IAM_HEADROOM_MIN = 50;
/** The oldest a ledger read may be when the drill launches from it: an export older than this is read again. */
export const STATE_MAX_AGE_S = 300;

export type DrillMode = "contain" | "detection_only";
export type Timing = "production" | "rig";

export interface PreflightFacts {
  readonly now_ms: number;
  /** The install's authority ledger, folded (a verified export or the live read). */
  readonly state: FoldState;
  /** When that ledger was read (an export's own read time): a read older than five minutes is refused. */
  readonly state_read_ms: number;
  /** The standing orders in force now: verifier/authority.ts `ordersInForce` over the same fold. */
  readonly orders_in_force: readonly DefendOrderView[];
  readonly mode: DrillMode;
  /** The launching session, as STS names it. */
  readonly caller_identity_arn: string;
  /** The account's newest creator-history generation: when its build started, and whether it disagrees. */
  readonly creator_history: { readonly started_ms: number; readonly disagrees: boolean } | null;
  /** Automatic actions the verifier has left this hour across standing orders. */
  readonly activations_left_hour: number;
  /** IAM's GetAccountSummary. */
  readonly iam_summary: {
    readonly Users: number;
    readonly UsersQuota: number;
    readonly Roles: number;
    readonly RolesQuota: number;
  };
  /** IAM users, roles and policies under the drill's root path, and drill stacks not yet deleted, from earlier runs. */
  readonly leftovers: { readonly objects: readonly string[]; readonly stacks: readonly string[] };
  readonly lane_stalled: boolean;
  /** Seconds since Defend's verifier last checked in; null when it never has. */
  readonly verifier_heartbeat_age_s: number | null;
  /** The verifier's own bound (verifier/heartbeat.ts HEARTBEAT_STALE_S). */
  readonly verifier_heartbeat_stale_s: number;
}

export interface DrillOrderFacts {
  /** The signed order's record, by its body's SHA-256: its lock is read from the ledger's decision on it. */
  readonly body_sha256: string;
  readonly id: string;
  readonly version: number;
  readonly sha256: string;
  readonly in_force_since_ms: number;
}

export type Preflight =
  | {
      readonly ok: true;
      readonly order: ProofOrderView;
      readonly defend_on: boolean;
      readonly orders: readonly DrillOrderFacts[];
      readonly timing: Timing;
    }
  | { readonly ok: false; readonly refusals: readonly Refusal[] };

/**
 * The one applied order for a run, by the one rule every step uses (the launch gate, the live check during the moves
 * and the statement): exactly one applied order names the run id, or there is none to run under.
 */
export function orderFor(records: ProofRecords, run: string): ProofOrderView | Refusal {
  const mine = records.orders.filter((o) => o.order.run_id === run);
  if (mine.length === 0) return refusal("no_order", `no applied order names run ${run}`);
  if (mine.length > 1) return refusal("order_repeat", `${mine.length} applied orders name run ${run}`);
  return mine[0] as ProofOrderView;
}

/** The signed order this rendered plan may launch under now, or the refusal that says why not. */
export function signedOrder(records: ProofRecords, r: Rendered, nowMs: number): ProofOrderView | Refusal {
  const o = orderFor(records, r.order.run_id);
  if (isRefusal(o)) return o;
  if (nowMs < o.effective_at)
    return refusal("no_order", `the order takes effect at ${new Date(o.effective_at).toISOString()}`);
  if (o.ended_at !== null && o.ended_at <= nowMs) return refusal("order_ended");
  if (o.sealed !== null) return refusal("order_sealed");
  if (nowMs < o.order.not_before_ms || nowMs >= o.order.expires_ms)
    return refusal("window_not_open", `${o.order.not_before} to ${o.order.expires}`);
  const hashes = ["pack_sha256", "boundary_sha256", "change_set_sha256"] as const;
  const diff = hashes.filter((k) => o.order[k] !== r.order[k]);
  if (diff.length > 0) return refusal("hashes_differ", diff.join(", "));
  const rest = [
    "scope",
    "ceiling_usd_cents",
    "lake_line_cents",
    "scan_interval_s",
    "anchor",
    "not_before",
    "expires",
  ] as const;
  const other = rest.filter((k) => canonicalJson(o.order[k] as never) !== canonicalJson(r.order[k] as never));
  if (other.length > 0) return refusal("order_differs", other.join(", "));
  return o;
}

export const isRefusal = (x: ProofOrderView | Refusal): x is Refusal => "code" in x;

/** The fresh-key and fresh-identity orders in force at `nowMs` over this plan's account and Region, out of rehearsal. */
export function drillOrdersIn(
  ordersInForce: readonly DefendOrderView[],
  r: Rendered,
  nowMs: number,
): { found: DrillOrderFacts[]; excluded: string[] } {
  const found: DrillOrderFacts[] = [];
  const excluded: string[] = [];
  const account = r.input.account;
  const region = r.input.region;
  for (const v of ordersInForce) {
    if (v.order.subtype !== "managed") continue;
    const o = v.order as ManagedOrder;
    if (!(DRILL_TEMPLATES as readonly string[]).includes(o.template.id)) continue;
    if (!o.scope.accounts.includes(account) || !o.scope.regions.includes(region)) continue;
    if (v.effective_at > nowMs || o.rehearse_until_ms > nowMs || o.not_before_ms > nowMs) continue;
    for (const p of o.exclude.paths) if (r.names.path.startsWith(p)) excluded.push(`${o.template.id} excludes ${p}`);
    found.push({
      body_sha256: v.body_sha256,
      id: o.template.id,
      version: o.template.version,
      sha256: o.template.sha256,
      in_force_since_ms: v.effective_at,
    });
  }
  found.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { found, excluded };
}

/**
 * The shortest lock and hold a production install ever has: the `defend.order` lock row, which a standing order and a
 * proof.order both wait (floors.json `min_s`, two keepers; one keeper waits longer), and a critical act's hold
 * (`defend.act.critical` and the signed `assurance.critical_hold`, never below `min_s`). Pinned here rather than read
 * from the kernel's floors, because a test rig shortens those floors in its own build; a test holds these equal to the
 * shipped floors.json. With the pair floor at zero, a two-keeper production order waits nothing, so the lock length
 * tells a rig from production per decision: the solo minimum for a solo order, the pair minimum for a pair order.
 */
export const PRODUCTION_MINIMUMS = Object.freeze({ order_lock_s: 0, order_solo_lock_s: 3600, act_hold_s: 300 });

export interface TimingRead {
  readonly timing: Timing;
  /** Every reason the timing reads as a test rig's; empty for production timing. */
  readonly why: readonly string[];
}

/**
 * Production or test timing, worked out from the signed records alone, never declared: the lock each order waited (the
 * ledger's decision on it: when it took effect minus when its signatures were complete), the proof.order's and each
 * standing order's the drill relies on, and the install's hold on a critical act (the signed `assurance.critical_hold`,
 * else the build's own hold row, and the one-keeper hold row), each against the production minimums. A record that
 * cannot be found reads as test timing: nothing unread counts as production.
 */
export function timingFromRecords(state: FoldState, orderHashes: readonly string[]): TimingRead {
  const why: string[] = [];
  for (const h of orderHashes) {
    const d = state.decisions.find((x) => x.body_sha256 === h && x.status === "applied");
    if (d === undefined || d.active_ms === null || d.effective_at === undefined) {
      why.push(`no applied decision on ${h.slice(0, 12)}`);
      continue;
    }
    const lock = Math.floor((d.effective_at - d.active_ms) / 1000);
    const minimum = d.solo ? PRODUCTION_MINIMUMS.order_solo_lock_s : PRODUCTION_MINIMUMS.order_lock_s;
    if (lock < minimum) why.push(`${d.kind} ${h.slice(0, 12)} waited a ${lock} s lock`);
  }
  const signed = state.policy["assurance.critical_hold"];
  const critical = typeof signed === "number" ? signed : holdSeconds("defend.act.critical");
  const hold = Math.min(critical, holdSeconds("defend.act.solo_keeper"));
  if (hold < PRODUCTION_MINIMUMS.act_hold_s) why.push(`a critical act is held ${hold} s`);
  return { timing: why.length === 0 ? "production" : "rig", why };
}

const ROLE_SESSION =
  /^arn:(aws(?:-cn|-us-gov)?):sts::(\d{12}):assumed-role\/([A-Za-z0-9+=,.@_-]+)\/[A-Za-z0-9+=,.@_-]+$/;

/**
 * Whether a session is one of the plan's launcher role: STS names the role behind a session without its path, so the
 * partition, the account and the role's name must each be the launcher's.
 */
export function sessionOfLauncher(sessionArn: string, launcherRoleArn: string): "yes" | "not_role" | "other_role" {
  const who = ROLE_SESSION.exec(sessionArn);
  if (who === null) return "not_role";
  const [, partition, account, role] = who;
  const want = /^arn:([a-z-]+):iam::(\d{12}):role\/(?:.*\/)?([A-Za-z0-9+=,.@_-]+)$/.exec(launcherRoleArn);
  return want !== null && want[1] === partition && want[2] === account && want[3] === role ? "yes" : "other_role";
}

export function preflight(f: PreflightFacts, r: Rendered): Preflight {
  const out: Refusal[] = [];
  const bad = escapes(r);
  if (bad.length > 0) out.push(refusal("policy_check_failed", bad.join("; ")));
  const who = sessionOfLauncher(f.caller_identity_arn, r.input.launcher_role_arn);
  if (who === "not_role") out.push(refusal("launcher_not_role"));
  else if (who === "other_role") out.push(refusal("launcher_not_planned"));

  if (f.now_ms - f.state_read_ms > STATE_MAX_AGE_S * 1000 || f.state_read_ms > f.now_ms)
    out.push(refusal("export_stale", `read ${Math.round((f.now_ms - f.state_read_ms) / 1000)} s ago`));
  const order = signedOrder(f.state.proof_records, r, f.now_ms);
  if (isRefusal(order)) out.push(order);

  const on = defendOn(f.state);
  const { found, excluded } = drillOrdersIn(f.orders_in_force, r, f.now_ms);
  if (f.mode === "contain") {
    if (!on) out.push(refusal("defend_off_asked_contained"));
    else {
      const have = new Set(found.map((o) => o.id));
      const missing = DRILL_TEMPLATES.filter((t) => !have.has(t));
      if (missing.length > 0) out.push(refusal("defend_orders_not_in_force", missing.join(", ")));
      if (excluded.length > 0) out.push(refusal("path_excluded", excluded.join("; ")));
    }
  }
  if (on && found.length > 0) {
    const g = f.creator_history;
    if (g === null) out.push(refusal("creator_history_missing"));
    else if (g.disagrees) out.push(refusal("creator_history_disagrees"));
    else if (g.started_ms > f.now_ms || f.now_ms - g.started_ms > CREATOR_HISTORY_MAX_AGE_S * 1000)
      out.push(refusal("creator_history_stale"));
    if (f.activations_left_hour < ACTIVATIONS_NEEDED)
      out.push(refusal("activations_low", `${f.activations_left_hour} left`));
    const hb = f.verifier_heartbeat_age_s;
    if (hb === null || hb > f.verifier_heartbeat_stale_s) out.push(refusal("verifier_stale"));
  }
  const live = f.state.proof_records.orders.some(
    (o) =>
      o.order.run_id !== r.order.run_id &&
      o.ended_at === null &&
      f.now_ms >= o.order.not_before_ms &&
      f.now_ms < o.order.expires_ms &&
      o.sealed === null,
  );
  if (live) out.push(refusal("drill_live"));
  if (f.leftovers.objects.length + f.leftovers.stacks.length > 0)
    out.push(refusal("drill_leftovers", [...f.leftovers.stacks, ...f.leftovers.objects].slice(0, 5).join(", ")));
  const c = scriptCounts();
  const s = f.iam_summary;
  if (s.UsersQuota - s.Users - c.user < IAM_HEADROOM_MIN || s.RolesQuota - s.Roles - c.role - 1 < IAM_HEADROOM_MIN)
    out.push(refusal("iam_quota_low"));
  if (f.lane_stalled) out.push(refusal("lane_stalled"));

  if (out.length > 0 || isRefusal(order)) return { ok: false, refusals: out };
  const orders = on ? found : [];
  const timing = timingFromRecords(f.state, [order.body_sha256, ...orders.map((o) => o.body_sha256)]).timing;
  return { ok: true, order, defend_on: on, orders, timing };
}
