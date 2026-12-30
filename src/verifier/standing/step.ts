// The sweep's step 9, `standing_orders`: night watch and managed orders (managed.ts), drained through one path.
//
// Per sweep, the order queues in drain order (the named lane, then the wide lane), at most MAX_MESSAGES_PER_SWEEP,
// whether or not an order is in force (with none, each message is deleted unread, past that cap while the sweep has
// time); with no fold served, none:
//
//   accept delivery.ts `acceptMessage`: strict JSON, an `aws.` source, the API-call detail type, an account in
//              Defend scope and a region an order names, each agreeing with the record. A refused message is deleted.
//   rewitness the trigger over the verifier's own intake index and kept bodies, before any order judges it: for night
//              watch LR-04's fan-out (rewitness.ts), whose counted mints are the offspring; for each managed order's
//              template its burst (not waited for when the template's clause already holds on the record) and the
//              creations a name may select (trigger.ts). A trigger the index does not hold yet (or cannot be read) is held: the message is kept,
//              untouched, until the index answers or the trigger is older than the creation bound, when it is
//              judged on what is proved, and what is not proved holds.
//   context the fold's live orders (verifier/authority.ts `ordersInForce`, the one reading the console shares), the
//              creator's baselines from the verifier's own digests (night-baseline.ts), and the live use check over
//              the index, the lane and IAM's own last-use read through the act role's observe session (night-use.ts).
//   judge `evaluateNightWatch` or `evaluateManaged` once per order, by its subtype; their slot claims make each
//              event act at most once, ever, across every order.
//   bind ((2)): each target a `fire` names becomes one act whose body is derived from the signed
//              order and this decision (firing-act.ts), carried on its `standing_fired` entry; one that cannot be
//              pinned is held `act_unavailable`, one already held live or past the live-item cap `budget`, and a
//              managed order's pinned identity on an excluded path or protected is held again (`excluded`,
//              `protected`). Its box is the order's (managed) or the night's.
//   record one ledger entry per target the decision names (`rehearsal_match`, `held_firing` with its reason,
//              `standing_fired` with its act), before the message is deleted; an entry that is not written keeps the message and
//              fails the step. A claiming decision's drafts are written first, once, as the event's manifest
//              (`defend/slots/drafts/`), so a decision whose entries were only partly written is finished, not lost.
//              A firing is handed on (`fired`: the act engine executes its acts) only after its entries are written.
//              The act mail cursor reads those entries and the outcomes the hands record.
//   pause under any pause no event is judged: one an order watches for is recorded as discarded before its message is
//              deleted, so no later delivery of it acts, and the drain reports how many it recorded. One a firing
//              claimed before the pause is settled as below, and never acted on.
//   retry a kept message comes back to a spent event slot (`already_claimed`): the event's manifest decides.
//              Every draft it holds that the ledger lacks is appended, then the event is settled (a `standing_fired`
//              goes to `recover`). With no manifest, nothing was written after the claim: the event is written as
//              `held_firing` with hold `store_failed`, so a keeper decides.
//   alarm every decision's closed alarms, once per code per sweep.
//
// The record is attacker-influenced JSON: it is parsed, projected, compared and hashed, never formatted or logged.

import { createHash } from "node:crypto";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { type AwsInstant, fromLastModified } from "../../authority/kernel/clock.js";
import { NIGHT_WATCH_BOUNDS, type StandingOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { CREATION_HISTORY_REGION, type HistoryEvidence } from "../../defend/creation-history-contract.js";
import { historyBinding, judgeCreationHistory } from "../../rules/clauses/creation-history-evidence.js";
import { creatorOf } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { IntakeScope } from "../intake/authentic.js";
import type { IntakeStore, LaneReader } from "../intake/event-index.js";
import type { IntakeQueue } from "../intake/index.js";
import type { Limits } from "../judge/limits.js";
import { identityProtected } from "../judge/protect.js";
import type { AppendResult, DefendEntry, EntryDraft } from "../ledger.js";
import { MAX_ACTIVE } from "../parse.js";
import { SLOTS_PREFIX } from "../store/slots.js";
import { offspringBackstop } from "../store/template-slots.js";
import type { Step, SweepContext } from "../sweep.js";
import { acceptMessage, type DeliveryRefusal, MAX_MESSAGES_PER_SWEEP } from "./accept.js";
import type { InstallFacts } from "./caller-clauses.js";
import type { CallerHistoryRead } from "./caller-history.js";
import { runClause } from "./clauses.js";
import { derive, type Target } from "./derive.js";
import {
  type Delivered,
  DISCARDED,
  eventSlotKey,
  type FiringSlots,
  type HoldReason,
  type JudgeFacts,
  ledgerTime,
  type OrderAlarm,
} from "./firing.js";
import {
  decisionSha256,
  defendTargetOf,
  type FiringAct,
  type FiringScope,
  firingAct,
  type KeyOwnerRead,
} from "./firing-act.js";
import { authoriseFiringHistory, historyTrigger } from "./firing-history.js";
import { keyOwnerInventory } from "./key-owner.js";
import { readKnownPolicies } from "./known-policies.js";
import {
  candidateTargets,
  evaluateManaged,
  liveRoom,
  type ManagedContext,
  type ManagedDecision,
  orderTemplate,
  pathExcluded,
} from "./managed.js";
import { readCreatorBaselines } from "./night-baseline.js";
import { type IamLastUse, type LiveUseSnapshots, readLiveUse } from "./night-use.js";
import {
  evaluateNightWatch,
  type NightDecision,
  type NightTarget,
  OFFSPRING_BINDERS,
  windowAt,
} from "./night-watch.js";
import { readFanoutWitness, witnessAlarms } from "./rewitness.js";
import { type Template, usesEventHistory } from "./templates.js";
import { listed, readBurstWitness, readFreshCreations } from "./trigger.js";

/**
 * A trigger the index cannot rewitness yet is held this long after its event time, then judged on what is proved: well
 * inside night watch's 15-minute creation bound, so that judgement still happens.
 */
export const REWITNESS_WAIT_MS = 10 * 60_000;
/** The orders function judges such a trigger again this often, for this long, before it keeps the message (U7). */
export const REWAIT_EVERY_MS = 2_000;
export const REWAIT_FOR_MS = 30_000;

/** One order in force, as the fold serves it: night watch or managed. */
export interface LiveNightOrder {
  readonly order: StandingOrder;
  readonly order_hash: string;
  readonly effective_at: number;
  readonly reviewed_at: number | null;
}

/** What the fold this sweep served says about Defend (Defend off or paused: no order in force); null when none was. */
export interface NightScope {
  readonly defend_accounts: readonly string[];
  readonly history_scope_since?: number | null;
  readonly protected_ids: readonly string[];
  readonly orders: readonly LiveNightOrder[];
  /** The orders a pause stops, signed or the verifier's own: they judge nothing, and `orders` is then empty. */
  readonly halted?: readonly LiveNightOrder[];
  readonly judge: JudgeFacts;
  readonly install?: InstallFacts | null;
  /**
   * Why firings need an approver this sweep: the license lacks Defend
   * (verifier/license.ts `firing`). Every target a `fire` names is then held with this reason, paged, and never bound
   * to an act. Null when firings may act. (A fold that is not healthy or a tampered prefix stops the drain itself:
   * it runs only behind the sweep's effect gate.)
   */
  readonly fire_hold: "unlicensed" | null;
}

/** A decision that names targets, by either evaluator. */
export type Decided = Exclude<NightDecision | ManagedDecision, { outcome: "ignore" }>;

/** A firing whose entries are written: the decision and the entries that record it, in order. */
export interface NightFiring {
  readonly order: LiveNightOrder;
  readonly trigger: Delivered;
  readonly history?: HistoryEvidence;
  readonly decision: Decided;
  readonly entries: readonly DefendEntry[];
}

export interface NightStepPorts {
  /** WD_ORDER_QUEUE, then WD_ORDER_WIDE_QUEUE. */
  readonly queues: readonly IntakeQueue[];
  readonly scope: () => NightScope | null;
  readonly intake: IntakeStore;
  readonly history?: Pick<IntakeStore, "get">;
  readonly callerHistory?: CallerHistoryRead;
  readonly lane: LaneReader;
  readonly iam: IamLastUse;
  readonly slots: FiringSlots;
  readonly append: (draft: EntryDraft) => Promise<AppendResult>;
  /** Whether the ledger behind `append` has stopped (a lost race): a kept message is then a race, not a refusal. */
  readonly ledgerStopped?: () => boolean;
  /** The event's manifest: the drafts of the one decision that claimed it, written once before any of them. */
  readonly drafts: DraftManifests;
  /** The Defend ledger's entries naming an event id; null when it could not be read. */
  readonly entriesFor: (eventId: string) => Promise<readonly DefendEntry[] | null>;
  /**
   * How a fired target becomes an act (firing-act.ts): the install its body names, the key owner read, and the
   * ledger's live items (`target_sha256` by item) for the live caps. Null while the composition has no act path.
   */
  readonly act: NightActPorts | null;
  /**
   * A written firing, handed on to act; a throw keeps the message. Null while the composition has no act
   * path: a firing is then held, every target `act_unavailable`, and no `standing_fired` is ever written.
   */
  readonly fired: ((f: NightFiring) => Promise<void>) | null;
  /** A written `standing_fired` whose firing may not have been handed on. A throw keeps the message. */
  readonly recover: ((entry: DefendEntry) => Promise<void>) | null;
  /** Raised once per code per drain; `count` is how many triggers this drain recorded as discarded. */
  readonly alarm: (code: OrderAlarm, count: number) => void | Promise<void>;
  readonly defend_role_arns: readonly string[];
  readonly all_firings_per_hour: number;
  /** The signed limits in effect: a managed order's hourly row and the account's standing-order live row. */
  readonly limits: Limits;
  readonly now: () => number;
  /** Whether the sweep still has time to delete unread, past MAX_MESSAGES_PER_SWEEP, what no order is in force to judge. */
  readonly discard: () => boolean;
  /** The orders function's pause: with it, a trigger the index cannot answer yet is judged again (REWAIT_*) first. */
  readonly sleep?: (ms: number) => Promise<void>;
  /**
   * The orders function's fresh reading of the authority ledger before each message is replayed, judged or discarded,
   * so a cancel or a pause signed while it waits stops it at once; false when the ledger could not be read (the message
   * is kept).
   */
  readonly refresh?: () => Promise<boolean>;
}

export interface NightActPorts {
  readonly scope: FiringScope;
  readonly owner: KeyOwnerRead;
  /** The `target_sha256` of every item the ledger holds live now. */
  readonly live: () => readonly string[];
  /** The standing-order acts live now, by order hash and account (`liveOrderActs`); none when absent. */
  readonly orders?: () => readonly { readonly order: string; readonly account: string }[];
}

/** The standing-order acts live now: each live item's `standing_fired` entry, by its order and its target's account. */
export function liveOrderActs(
  entries: readonly DefendEntry[],
  liveAct12: ReadonlySet<string>,
): { readonly order: string; readonly account: string }[] {
  return entries.flatMap((e) => {
    const h = e.act_hash;
    const items = (e.firing as { plan?: { items?: readonly { target?: { account?: unknown } }[] } } | undefined)?.plan
      ?.items;
    const account = items?.[0]?.target?.account;
    if (e.kind !== "standing_fired" || typeof h !== "string" || !liveAct12.has(h.slice(0, 12))) return [];
    return typeof e.order === "string" && typeof account === "string" ? [{ order: e.order, account }] : [];
  });
}

/** A fired target with the act its `standing_fired` entry carries. */
export type ActTarget = NightTarget & { readonly act?: FiringAct };

export interface NightReport {
  received: number;
  fired: number;
  held: number;
  rehearsed: number;
  ignored: number;
  /** Triggers this drain was the first to record as discarded under a pause. */
  discarded: number;
  /** Messages kept for the index to rewitness their trigger. */
  waiting: number;
  /** Messages kept because an entry was not written or a firing was not handed on. */
  failed: number;
  /** Why ledger appends failed, by the append's own closed reason: a lost race is retried, never hidden. */
  append_failed: Partial<Record<Extract<AppendResult, { ok: false }>["reason"], number>>;
  refused: Partial<Record<DeliveryRefusal, number>>;
  alarms: OrderAlarm[];
}

/** Write-once manifests of a claiming decision's drafts, keyed by the trigger's event id. */
export interface DraftManifests {
  put(eventId: string, drafts: readonly EntryDraft[]): Promise<"written" | "exists">;
  /** The drafts written for the event; null when none was. Throws when it could not be read. */
  get(eventId: string): Promise<readonly EntryDraft[] | null>;
}

export const DRAFTS_PREFIX = `${SLOTS_PREFIX}drafts/`;

export function draftsKey(eventId: string): string {
  return `${DRAFTS_PREFIX}${createHash("sha256").update(eventId, "utf8").digest("hex")}.json`;
}

const DRAFT_FIELDS = new Set(["kind", "order", "delivery", "event", "hold", "act_hash", "firing", "expires_at"]);

/** One manifest draft by its closed shape: a claiming kind and the fields draftsOf writes, nothing else. */
function readDraft(v: unknown, triggerId: string): EntryDraft | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (!Object.keys(o).every((k) => DRAFT_FIELDS.has(k))) return null;
  if (!CLAIMING.has(o.kind as string) || typeof o.order !== "string" || typeof own(o.event, "event_id") !== "string")
    return null;
  if (typeof o.delivery !== "string" || typeof o.event !== "object" || o.event === null || Array.isArray(o.event)) {
    return null;
  }
  if (o.hold !== undefined && typeof o.hold !== "string") return null;
  if (o.firing !== undefined) {
    // A firing's act names this order and this trigger: nothing else is completed from a manifest.
    const f = o.firing;
    if (o.kind !== "standing_fired" || typeof o.act_hash !== "string" || typeof o.expires_at !== "string") return null;
    if (own(f, "order") !== o.order || own(own(f, "trigger"), "event_id") !== triggerId) return null;
  } else if (o.act_hash !== undefined || o.expires_at !== undefined) return null;
  return o as unknown as EntryDraft;
}

/** The manifests over the verifier's own write-once store. */
export function storeDraftManifests(store: {
  putOnce(rel: string, text: string): Promise<"written" | "exists">;
  read(rel: string): Promise<{ readonly state: string; readonly text?: string }>;
}): DraftManifests {
  return {
    put: (eventId, drafts) =>
      store.putOnce(draftsKey(eventId), canon({ v: 1, event_id: eventId, drafts: [...drafts] } as never)),
    async get(eventId) {
      const r = await store.read(draftsKey(eventId));
      if (r.state === "absent") return null;
      if (r.state !== "present" || r.text === undefined) throw new RangeError("the manifest is not readable");
      const parsed = parseCanonical(r.text);
      if (!parsed.ok) throw new RangeError("not a manifest");
      const m: unknown = parsed.value;
      const list = own(m, "drafts");
      if (own(m, "v") !== 1 || own(m, "event_id") !== eventId || !Array.isArray(list)) {
        throw new RangeError("not a manifest");
      }
      if (list.length === 0) throw new RangeError("not a manifest");
      const out = list.map((d) => readDraft(d, eventId));
      if (out.some((d) => d === null)) throw new RangeError("not a manifest");
      return out as EntryDraft[];
    },
  };
}

/** Whether a ledger entry records this draft: its kind, order, delivery, hold and event, compared canonically. */
function records(e: DefendEntry, d: EntryDraft): boolean {
  const pick = (o: Record<string, unknown>) =>
    canon({
      kind: o.kind ?? null,
      order: o.order ?? null,
      delivery: o.delivery ?? null,
      hold: o.hold ?? null,
      act_hash: o.act_hash ?? null,
      event: o.event ?? null,
    } as never);
  return pick(e as Record<string, unknown>) === pick(d as unknown as Record<string, unknown>);
}

const CLAIMING = new Set(["standing_fired", "held_firing"]);
const CLOSED_SLOTS: FiringSlots = { putIfAbsent: () => Promise.resolve(false), claimant: () => Promise.resolve("") };
const UNREAD = new Set(["index_unread", "bodies_unread", "trigger_absent"]);

/** The targets the offspring binders name, for IAM's last-use reads. */
function targetsOf(records: readonly Delivered[]): Target[] {
  return records.flatMap((d) => {
    const binder = OFFSPRING_BINDERS[String(own(d.raw, "eventName"))];
    const r = binder === undefined ? null : derive(binder, d.raw);
    return r?.ok === true ? [r.target] : [];
  });
}

/** The entries one decision writes, in order: what is held or rehearsed first, what fires last. */
export function draftsOf(d: Decided, history?: HistoryEvidence): EntryDraft[] {
  const rehearse = d.outcome === "rehearse";
  return [...d.held, ...d.fire].map((t: ActTarget & { hold?: HoldReason }) => ({
    kind: rehearse ? "rehearsal_match" : t.hold !== undefined ? "held_firing" : "standing_fired",
    order: t.order,
    delivery: t.delivery,
    event: { ...t.event, ...(history === undefined ? {} : { history }) },
    ...(t.hold === undefined ? {} : { hold: t.hold }),
    ...(t.act === undefined || rehearse || t.hold !== undefined
      ? {}
      : { act_hash: t.act.act_hash, firing: t.act.body, expires_at: t.act.expires_at }),
  }));
}

const targetSha = (t: Json): string => createHash("sha256").update(canon(t), "utf8").digest("hex");

/**
 * (2): each target a `fire` decision names becomes one act, derived from the signed order and this decision. A target
 * that cannot be pinned, or whose act the plan builder refuses, is held `act_unavailable`; one already held live by
 * another act, or past the ledger's live-item cap, is held `budget`; a managed order's pinned identity on an excluded
 * path, or protected by Defend or the order, is held again. Nothing is acted on that is not bound.
 */
async function bindActs(
  a: NightActPorts,
  o: LiveNightOrder,
  s: NightScope,
  trigger: Delivered,
  d: Decided,
  now: number,
  limits: Limits,
  history?: HistoryEvidence,
): Promise<Decided> {
  const m = o.order.subtype === "managed" ? o.order : null;
  const win = o.order.subtype === "night_watch" ? windowAt(o.order.window, now) : null;
  const night = win === null ? new Date(now).toISOString().slice(0, 10) : win.inside ? win.night : null;
  const decision_sha256 = decisionSha256(o.order_hash, d);
  const active = a.live();
  const live = new Set(active);
  const guarded = new Set([...s.protected_ids, ...(m?.protect ?? [])]);
  // The orders' own pool, apart from the people's (parse.ts), inside the ledger's whole capacity.
  const account = String(own(trigger.raw, "recipientAccountId"));
  let room = Math.min(liveRoom(o.order_hash, o.order, account, a.orders?.() ?? [], limits), MAX_ACTIVE - active.length);
  const fire: ActTarget[] = [];
  const held = [...d.held];
  for (const t of d.fire) {
    const target = await defendTargetOf(t.target, a.owner);
    const arn = String(target?.arn);
    const guard =
      target === null
        ? null
        : m !== null && pathExcluded(arn, m.exclude.paths)
          ? "excluded"
          : identityProtected(target, guarded)
            ? "protected"
            : null;
    if (guard !== null) {
      held.push({ ...t, hold: guard });
      continue;
    }
    const act =
      target === null || night === null
        ? null
        : firingAct({
            scope: a.scope,
            order_hash: o.order_hash,
            order_class: o.order.class,
            night,
            trigger: {
              event_id: String(own(trigger.raw, "eventID")),
              sha256: trigger.sha256,
              ...(history === undefined ? {} : { history_binding: historyBinding(history) }),
            },
            decision_sha256,
            target: t,
            defend: target,
            now_ms: now,
          });
    if (act === null) {
      held.push({ ...t, hold: "act_unavailable" });
      continue;
    }
    const items = ((act.body.plan as { items: readonly { target: Json }[] }).items ?? []).map((i) =>
      targetSha(i.target),
    );
    if (items.some((h) => live.has(h)) || items.length > room) {
      held.push({ ...t, hold: "budget" });
      continue;
    }
    for (const h of items) live.add(h);
    room -= items.length;
    fire.push({ ...t, act });
  }
  if (fire.length > 0) return { ...d, fire, held } as Decided;
  return { ...d, outcome: "hold", fire: [], held, alarms: [...d.alarms, "DEFEND_ORDER_HELD"] } as Decided;
}

/** What a managed template's judgement reads from the index for one trigger, shared by the orders that name it. */
interface ManagedReads {
  readonly facts: ManagedContext["facts"];
  readonly creations: ManagedContext["creations"];
  readonly used: ManagedContext["used"];
}

function atValid(trigger: Delivered, now: number): boolean {
  const at = Date.parse(String(own(trigger.raw, "eventTime")));
  return at <= now && now - at <= NIGHT_WATCH_BOUNDS.creation_bound_s * 1000;
}

const NO_FACTS = { history: null, burst: null } as const;

/**
 * The reads one template needs for `trigger`: its burst witness, the creations its names may select, the customer
 * policies its clause may judge, and the live use of the targets it could name. `wait` while the index cannot answer
 * yet and the trigger is fresh; past that, whatever is unread is null and holds.
 */
async function managedReads(
  p: NightStepPorts,
  t: Template,
  trigger: Delivered,
  scope: IntakeScope,
  now: number,
  fresh: boolean,
  history: HistoryEvidence | null,
  install: InstallFacts | null,
  snapshots: LiveUseSnapshots,
): Promise<ManagedReads | "wait"> {
  const inventory = keyOwnerInventory(trigger.raw);
  const needsPolicy =
    t.trigger.clause === "grant_admin_equivalent" &&
    String(own(trigger.raw, "eventName")).startsWith("Attach") &&
    /:iam::[0-9]{12}:policy\//.test(String(own(own(trigger.raw, "requestParameters"), "policyArn")));
  const policies = needsPolicy ? await readKnownPolicies(p.intake, trigger, scope, now).catch(() => null) : null;
  // A clause that holds on the record is judged at once: the burst then only adds lineage, so it is never waited for.
  const clause =
    t.trigger.clause === null ? null : runClause(t.trigger.clause, trigger.raw, { inventory, policies, install });
  const burst = t.trigger.burst === null ? null : await readBurstWitness(p.intake, t, trigger, scope, inventory, now);
  const made =
    t.reach === "offspring" || t.bind.fresh_s === null
      ? null
      : await readFreshCreations(p.intake, trigger, t.bind.fresh_s, scope, now);
  const unread =
    (needsPolicy && policies === null) ||
    (burst !== null && burst.why !== null && UNREAD.has(burst.why) && clause?.holds !== true) ||
    made?.complete === false;
  if (unread && fresh) return "wait";
  const needCaller = t.trigger.unusual !== null && clause?.holds === true && atValid(trigger, now);
  const caller = needCaller && p.callerHistory ? await p.callerHistory(t, trigger).catch(() => null) : null;
  if (fresh && needCaller && p.callerHistory && !caller) return "wait";
  const origin = creatorOf(trigger.raw).principal;
  const creations = made === null ? [] : made.complete ? made.creations.filter((c) => c.origin === origin) : null;
  const lineage = [trigger, ...(burst?.holds === true ? burst.events : [])];
  const from = Math.min(
    ...(creations ?? []).map((c) => c.at_ms),
    ...lineage.map((d) => Date.parse(String(own(d.raw, "eventTime") ?? ""))),
  );
  const ports = { store: p.intake, lane: p.lane, scope, iam: p.iam };
  // Only offspring use lane evidence. A listed caller is checked against the signed inventory instead.
  const targets = candidateTargets(t, lineage, creations);
  const live = await readLiveUse(ports, from, now, origin, targets, snapshots);
  if (fresh && targets.length > 0 && !live.complete) return "wait";
  return {
    facts: { inventory, history, burst, caller, policies, install },
    creations,
    used: live.used,
  };
}

/** Whether an order could act on the event: in its scope, and a call its template names or, for night watch, a mint. */
function watches(s: NightScope, { order }: LiveNightOrder, raw: unknown): boolean {
  const account = String(own(raw, "recipientAccountId"));
  const { accounts, regions } = order.scope;
  if (![s.defend_accounts, accounts].every((x) => x.includes(account))) return false;
  if (!regions.includes(String(own(raw, "awsRegion")))) return false;
  if (order.subtype === "night_watch")
    return Object.hasOwn(OFFSPRING_BINDERS, String(own(raw, "eventName"))) && own(raw, "errorCode") == null;
  const tpl = orderTemplate(order);
  return tpl !== null && listed(tpl.template, raw);
}

type Kept = "decided" | "keep" | "wait";

/** One accepted message: rewitness, judge under every order, record, hand on. */
async function judgeOne(
  p: NightStepPorts,
  s: NightScope,
  trigger: Delivered,
  r: NightReport,
  alarms: Set<OrderAlarm>,
  mayStartEffect: () => boolean,
  snapshots: LiveUseSnapshots,
): Promise<Kept> {
  const now = p.now();
  const at = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  const fresh = now - at < REWITNESS_WAIT_MS;
  const intakeScope = { accounts: new Set(s.defend_accounts) };
  const nightOrders = s.orders.some((o) => o.order.subtype === "night_watch");
  const w = nightOrders ? await readFanoutWitness(p.intake, trigger, intakeScope, now) : null;
  if (w !== null && w.why !== null && UNREAD.has(w.why) && fresh) return "wait";
  for (const a of w === null ? [] : witnessAlarms(w)) alarms.add(a);
  const offspring = w?.holds === true ? w.offspring : [];
  const creator = nightOrders ? await readCreatorBaselines(p.intake, at, now) : null;
  const account = String(own(trigger.raw, "recipientAccountId"));
  const region = String(own(trigger.raw, "awsRegion"));
  let history: HistoryEvidence | undefined;
  const historyOrders = new Set<string>();
  // Every managed template's reads, before any order records anything: a wait keeps the message for all of them.
  const reads = new Map<string, ManagedReads>();
  for (const o of s.orders) {
    const tpl = o.order.subtype === "managed" ? orderTemplate(o.order) : null;
    const key = tpl === null ? null : `${tpl.template.id}@${tpl.template.version}`;
    // A template whose events do not name this call can never match it: its index reads would only make it wait.
    if (tpl === null || key === null || !watches(s, o, trigger.raw)) continue;
    const useHistory = usesEventHistory(tpl.template);
    if (useHistory) historyOrders.add(o.order_hash);
    if (reads.has(key)) continue;
    let evidence: HistoryEvidence | null = null;
    const timely = at <= now && now - at <= NIGHT_WATCH_BOUNDS.creation_bound_s * 1_000;
    if (useHistory && region === CREATION_HISTORY_REGION && timely) {
      history ??= await judgeCreationHistory(
        async (k) => {
          if (!mayStartEffect()) throw new Error("Creator history deadline");
          const got = await p.history?.get(k);
          if (!mayStartEffect()) throw new Error("Creator history deadline");
          return got?.text ?? null;
        },
        { account, ...historyTrigger(trigger, at), scopeSince: s.history_scope_since ?? null },
      );
      evidence = history;
    }
    const got = await managedReads(
      p,
      tpl.template,
      trigger,
      intakeScope,
      now,
      fresh,
      evidence,
      s.install ?? null,
      snapshots,
    );
    if (got === "wait") return "wait";
    reads.set(key, got);
  }
  const lineage = [trigger, ...offspring];
  const from = Math.min(...lineage.map((d) => Date.parse(String(own(d.raw, "eventTime") ?? ""))));
  const ports = { store: p.intake, lane: p.lane, scope: intakeScope, iam: p.iam };
  const live = nightOrders
    ? await readLiveUse(ports, from, now, creatorOf(trigger.raw).principal, targetsOf(lineage))
    : null;
  const instant: AwsInstant = fromLastModified(Number.isSafeInteger(at) && at > 0 ? at : now);
  const base = {
    now_ms: now,
    at: instant,
    judge: s.judge,
    defend_accounts: s.defend_accounts,
    protected_ids: s.protected_ids,
    defend_role_arns: p.defend_role_arns,
  };
  const id = String(own(trigger.raw, "eventID") ?? "");
  const have = await p.entriesFor(id).catch(() => null);
  if (have === null) return "keep";
  let recorded = false;
  for (const o of s.orders) {
    const ref = { order_hash: o.order_hash, effective_at: o.effective_at, reviewed_at: o.reviewed_at };
    const heldForOrder = (e: DefendEntry) => e.kind === "held_firing" && e.order === o.order_hash;
    const held = have.some(heldForOrder);
    const slots = held ? CLOSED_SLOTS : p.slots;
    let d: NightDecision | ManagedDecision;
    if (o.order.subtype === "night_watch") {
      d = await evaluateNightWatch(
        trigger,
        offspring,
        {
          ...base,
          ...ref,
          order: o.order,
          inventory: keyOwnerInventory(trigger.raw),
          all_firings_per_hour: offspringBackstop(p.all_firings_per_hour, p.limits),
          used: live?.used ?? (() => null),
          fanout: w?.holds === true ? w.fanout : null,
          witness_alarms: w === null ? [] : witnessAlarms(w),
          creator,
        },
        slots,
      );
    } else {
      const tpl = orderTemplate(o.order);
      const got = tpl === null ? undefined : reads.get(`${tpl.template.id}@${tpl.template.version}`);
      d = await evaluateManaged(
        trigger,
        {
          ...base,
          ...ref,
          order: o.order,
          limits: p.limits,
          facts: got?.facts ?? { ...NO_FACTS, inventory: keyOwnerInventory(trigger.raw) },
          creations: got?.creations ?? null,
          used: got?.used ?? (() => null),
          live: p.act?.orders?.() ?? [],
        },
        slots,
      );
    }
    for (const a of d.alarms) alarms.add(a);
    if (d.outcome === "ignore") {
      if (d.why !== "already_claimed" || recorded) {
        if (d.why !== "already_claimed") r.ignored += 1;
        continue;
      }
      const settled = await settle(p, s, o, trigger);
      if (settled === "keep") return "keep";
      // An order that held this event before claims nothing now, so it cannot answer for whoever did claim it.
      recorded = !held;
      if (settled === "held") {
        r.held += 1;
        alarms.add("DEFEND_ORDER_HELD");
      }
      continue;
    }
    if (d.outcome === "rehearse" && s.fire_hold) {
      const hold = s.fire_hold;
      d = { ...d, held: [...d.held, ...d.fire.map((t) => ({ ...t, hold }))], fire: [] };
    }
    const evidence = historyOrders.has(o.order_hash) ? history : undefined;
    const fired = p.act === null || s.fire_hold === "unlicensed" ? null : p.fired;
    if (d.outcome === "fire" && fired === null) {
      const hold = s.fire_hold ?? "act_unavailable";
      const held = [...d.held, ...d.fire.map((t) => ({ ...t, hold }))];
      d = { ...d, outcome: "hold", fire: [], held, alarms: [...d.alarms, "DEFEND_ORDER_HELD"] } as Decided;
      alarms.add("DEFEND_ORDER_HELD");
    } else if (d.outcome === "fire" && p.act !== null && fired !== null) {
      d = await bindActs(p.act, o, s, trigger, d, now, p.limits, evidence);
      for (const x of d.alarms) alarms.add(x);
    }
    const written: DefendEntry[] = [];
    const drafts = draftsOf(d, evidence);
    // A hold that claimed no event leaves it to the orders after this one, whatever budget it spent.
    const claimed = d.slots.includes(eventSlotKey(id));
    if (claimed) {
      const put = await p.drafts.put(id, drafts).catch(() => null);
      // Not written now: the next delivery finds the event claimed and settles it from whatever manifest holds.
      if (put !== "written") return "keep";
    } else if (d.outcome === "hold") {
      // Record the trigger first so even a partial hold closes this order on redelivery.
      drafts.sort((a, b) => Number(own(b.event, "event_id") === id) - Number(own(a.event, "event_id") === id));
    }
    for (const draft of drafts) {
      if (!claimed && d.outcome === "hold") {
        const eventId = String(own(draft.event, "event_id"));
        const prior = await p.entriesFor(eventId);
        if (prior === null) return "keep";
        if (prior.some(heldForOrder)) continue;
      }
      const a = await p.append(draft);
      if (!a.ok) return "keep";
      written.push(a.entry);
    }
    recorded = recorded || claimed;
    const firing: NightFiring | null =
      d.outcome === "rehearse"
        ? null
        : {
            order: o,
            trigger,
            decision: d,
            entries: written,
            ...(evidence === undefined ? {} : { history: evidence }),
          };
    if (d.outcome === "fire" && fired !== null && firing !== null) {
      try {
        await fired(firing);
      } catch {
        return "keep";
      }
      r.fired += 1;
    } else if (d.outcome === "hold") r.held += 1;
    else r.rehearsed += 1;
  }
  return "decided";
}

/** A spent event slot that nothing this sweep recorded: the ledger decides, as delivery.ts `settleClaimed` does. */
async function settle(
  p: NightStepPorts,
  s: NightScope,
  o: LiveNightOrder,
  trigger: Delivered,
): Promise<"settled" | "held" | "keep"> {
  const id = String(own(trigger.raw, "eventID") ?? "");
  let order = o.order_hash;
  try {
    const manifest = await p.drafts.get(id);
    if (manifest !== null) return finish(p, manifest, s, trigger);
    const entries = await p.entriesFor(id);
    if (entries === null) return "keep";
    const claim = (await p.slots.claimant?.(eventSlotKey(id))) ?? "";
    if (claim === DISCARDED) return "settled";
    const [by, on] = claim.split(".");
    // Claimed as another trigger's offspring: that firing's manifest records it, whenever its own message returns.
    if (on && on !== id && (await p.drafts.get(on))?.some((x) => own(x.event, "event_id") === id)) return "settled";
    if (by && s.orders.some((x) => x.order_hash === by)) order = by;
    // Another order's hold claimed nothing, so it does not account for the claim, unless it is the one filed here for a
    // claiming order out of force. A slot that names no claimant is answered for by any entry.
    const prior = entries.filter(
      (e) =>
        e.kind === "standing_fired" ||
        (e.kind === "held_firing" && (!by || e.order === by || (order !== by && e.hold === "store_failed"))),
    );
    for (const e of prior) {
      if (e.kind !== "standing_fired" || s.halted?.length) continue;
      if (e.firing !== undefined && !(await allowDraftHistory(p, s, trigger, e))) return "keep";
      await p.recover?.(e);
    }
    if (prior.length > 0) return "settled";
  } catch {
    return "keep";
  }
  const a = await p.append({
    kind: "held_firing",
    order,
    delivery: trigger.delivery,
    event: {
      account: String(own(trigger.raw, "recipientAccountId")),
      region: String(own(trigger.raw, "awsRegion")),
      event_id: id,
      event_time: ledgerTime(Date.parse(String(own(trigger.raw, "eventTime")))),
      sha256: trigger.sha256,
    },
    hold: "store_failed",
  });
  return a.ok ? "held" : "keep";
}

function allowDraftHistory(p: NightStepPorts, s: NightScope, trigger: Delivered, draft: EntryDraft | DefendEntry) {
  if (s.fire_hold) return false;
  const order = s.orders.find((o) => o.order_hash === draft.order)?.order;
  const since = s.defend_accounts.includes(String(own(draft.event, "account"))) ? s.history_scope_since : null;
  const get = async (k: string) => (await p.history?.get(k))?.text ?? null;
  return authoriseFiringHistory(get, draft, order, since ?? null, s.protected_ids, trigger, {
    scope: async () => s,
    manifests: p.drafts,
    now: p.now,
  });
}

/** A claimed event's manifest, finished for its original trigger; under a pause, held and never acted on. */
async function finish(
  p: NightStepPorts,
  manifest: readonly EntryDraft[],
  s: NightScope,
  trigger: Delivered,
): Promise<"settled" | "held" | "keep"> {
  const halted = (s.halted?.length ?? 0) > 0;
  try {
    for (const draft of manifest) {
      if (draft.kind !== "standing_fired" || draft.firing === undefined || halted) continue;
      if (!(await allowDraftHistory(p, s, trigger, draft))) return "keep";
    }
    const fired: DefendEntry[] = [];
    // The same per-target live check bindActs made at judgement, on the live items as they now stand: a target
    // another act already holds live is held, never given a second live act by a replayed manifest.
    const liveNow = new Set(p.act?.live() ?? []);
    const itemsOf = (draft: EntryDraft): string[] =>
      draft.kind !== "standing_fired" || draft.firing === undefined
        ? []
        : ((draft.firing.plan as { items?: readonly { target: Json }[] } | undefined)?.items ?? []).map((i) =>
            targetSha(i.target),
          );
    for (const draft of manifest) {
      const have = await p.entriesFor(String(own(draft.event, "event_id")));
      if (have === null) return "keep";
      const budget: EntryDraft = {
        kind: "held_firing",
        order: draft.order,
        delivery: draft.delivery,
        event: draft.event,
        hold: "budget",
      };
      const unfired: EntryDraft = { ...budget, hold: "store_failed" };
      const order = s.orders.find((o) => o.order_hash === draft.order)?.order;
      let entry = have.find(
        (e) => records(e, draft) || (draft.kind === "standing_fired" && (records(e, budget) || records(e, unfired))),
      );
      const items = itemsOf(draft);
      if (entry === undefined) {
        const full =
          draft.kind === "standing_fired" &&
          (items.some((h) => liveNow.has(h)) ||
            (order !== undefined &&
              ((p.act?.live().length ?? 0) >= MAX_ACTIVE ||
                liveRoom(
                  String(draft.order),
                  order,
                  String(own(draft.event, "account")),
                  p.act?.orders?.() ?? [],
                  p.limits,
                ) < 1)));
        const a = await p.append(halted && draft.kind === "standing_fired" ? unfired : full ? budget : draft);
        if (!a.ok) return "keep";
        entry = a.entry;
      }
      if (entry.kind === "standing_fired") {
        fired.push(entry);
        for (const h of items) liveNow.add(h);
      }
    }
    if (!halted) for (const e of fired) await p.recover?.(e);
    return fired.length > 0 ? "settled" : "held";
  } catch {
    return "keep";
  }
}

/**
 * An event that arrives under a pause. None is judged: one an order watches for is recorded as discarded, and counted
 * by the call that wrote the record, once it reads back that no claim landed first (`unsure` when it cannot). One whose
 * slot could not be filled stays on its queue, already counted, to be filled on its next delivery. One a firing claimed
 * before the pause, whose entries were lost, is recorded held with its page, never dropped.
 */
async function unjudged(
  p: NightStepPorts,
  s: NightScope,
  orders: readonly LiveNightOrder[],
  trigger: Delivered,
  r: NightReport,
): Promise<"settled" | "held" | "keep" | "discarded" | "unsure"> {
  const slot = eventSlotKey(String(own(trigger.raw, "eventID") ?? ""));
  let begun = false;
  let wrote = false;
  try {
    let by = await p.slots.claimant?.(slot);
    if (by === null) {
      if (!orders.some((o) => watches(s, o, trigger.raw))) return "settled";
      begun = true;
      wrote = (await p.slots.discard?.(slot)) === true;
      by = await p.slots.claimant?.(slot);
    }
    if (by == null) return "keep";
    if (by === DISCARDED) {
      if (wrote) r.discarded += 1;
      if ((await p.slots.fill?.(slot)) === false) return "keep";
      return wrote ? "discarded" : "settled";
    }
  } catch {
    return begun ? "unsure" : "keep";
  }
  // A claim that landed first stands, and is settled as one.
  return settle(p, { ...s, orders }, orders[0] as LiveNightOrder, trigger);
}

/** One sweep's drain of the order queues under the night watch orders in force. */
export async function drainNight(given: NightStepPorts, mayStartEffect: () => boolean): Promise<NightReport> {
  const r: NightReport = {
    received: 0,
    fired: 0,
    held: 0,
    rehearsed: 0,
    ignored: 0,
    discarded: 0,
    waiting: 0,
    failed: 0,
    append_failed: {},
    refused: {},
    alarms: [],
  };
  // Every failed append keeps its closed reason in the report, so a lost ledger race is named, never dropped.
  const p: NightStepPorts = {
    ...given,
    append: async (draft) => {
      const a = await given.append(draft);
      if (!a.ok) r.append_failed[a.reason] = (r.append_failed[a.reason] ?? 0) + 1;
      return a;
    },
  };
  const alarms = new Set<OrderAlarm>();
  const s = p.scope();
  const halted = (s?.halted?.length ?? 0) > 0;
  const regions = [...new Set([...(s?.orders ?? []), ...(s?.halted ?? [])].flatMap((o) => o.order.scope.regions))];
  const seen = new Set<string>();
  // No order in force: nothing could judge these, now or later (an order judges only events after it took effect), so
  // they are deleted unread, ten to a call, and past the judging cap while the sweep has time (`discard`): a large
  // estate's routed writes never age into a page while no order exists, and the steps after this one keep their time.
  const idle = s?.orders.length === 0 && !halted;
  // Under a pause they are read as freely: each is discarded, or is a firing's own lost record.
  const free = idle || halted;
  // Whether every discard this drain began is known to be its own or a claim's; if not, the index counts them later.
  let exact = true;
  const failures = () => Object.values(r.append_failed).reduce((n, x) => n + (x ?? 0), 0);
  /** One accepted message: discarded or settled under a pause, else finished from its manifest or judged. */
  const dispose = async (trigger: Delivered, id: string, snapshots: LiveUseSnapshots): Promise<Kept> => {
    // Read before anything of this event is replayed or judged: the wait for it may have outlasted the last reading.
    const now = p.refresh === undefined ? s : (await p.refresh()) ? p.scope() : null;
    if (now === null || !mayStartEffect()) return "keep";
    let got: Awaited<ReturnType<typeof unjudged>>;
    if (now.halted?.length) {
      got = await unjudged(p, now, now.halted, trigger, r);
      if (got === "settled") r.ignored += 1;
      if (got === "unsure") {
        exact = false;
        return "keep";
      }
    } else {
      const known = Promise.all([p.drafts.get(id), p.slots.claimant?.(eventSlotKey(id))]);
      const [replay, by] = await known.catch(() => [undefined, undefined] as const);
      if (replay === undefined) return "keep";
      if (by === DISCARDED) {
        if ((await p.slots.fill?.(eventSlotKey(id))) === false) return "keep";
        r.ignored += 1;
        return "decided";
      }
      if (replay === null) return judgeOne(p, now, trigger, r, alarms, mayStartEffect, snapshots);
      got = await finish(p, replay, now, trigger);
    }
    if (got === "held") {
      r.held += 1;
      alarms.add("DEFEND_ORDER_HELD");
    }
    return got === "keep" ? "keep" : "decided";
  };
  try {
    for (const queue of p.queues) {
      while (s !== null && mayStartEffect() && (r.received < MAX_MESSAGES_PER_SWEEP || (free && p.discard()))) {
        const batch = await queue.receive(free ? 10 : Math.min(10, MAX_MESSAGES_PER_SWEEP - r.received));
        if (batch.length === 0) break;
        if (idle) {
          r.received += batch.length;
          r.ignored += batch.length;
          await queue.delete(batch.map((m) => m.receiptHandle));
          continue;
        }
        for (const m of free ? batch : batch.slice(0, MAX_MESSAGES_PER_SWEEP - r.received)) {
          r.received += 1;
          const a = acceptMessage(m.body, { defend_accounts: s.defend_accounts, regions });
          if (!a.ok || seen.has(a.event.event_id)) {
            if (!a.ok) r.refused[a.refusal] = (r.refused[a.refusal] ?? 0) + 1;
            await queue.delete([m.receiptHandle]);
            continue;
          }
          seen.add(a.event.event_id);
          if (!mayStartEffect()) {
            r.failed += 1;
            continue;
          }
          const snapshots: LiveUseSnapshots = new Map();
          const failsBefore = failures();
          let k = await dispose(a.delivered, a.event.event_id, snapshots);
          for (
            let n = REWAIT_FOR_MS / REWAIT_EVERY_MS;
            k === "wait" && p.sleep !== undefined && n > 0 && mayStartEffect();
            n--
          ) {
            await p.sleep(REWAIT_EVERY_MS);
            k = await dispose(a.delivered, a.event.event_id, snapshots);
          }
          if (k === "wait") r.waiting += 1;
          else if (k === "keep") {
            r.failed += 1;
            // A hand stopped by the ledger (its intent lost the race) keeps the message for the same closed reason.
            if (failures() === failsBefore && p.ledgerStopped?.() === true) {
              r.append_failed.stopped = (r.append_failed.stopped ?? 0) + 1;
            }
          } else await queue.delete([m.receiptHandle]);
        }
      }
    }
  } finally {
    // What this drain already recorded is reported even when a later queue call throws.
    if (r.discarded > 0 && exact) alarms.add("DEFEND_PAUSED");
    r.alarms = [...alarms].sort();
    for (const code of r.alarms) await p.alarm(code, r.discarded);
  }
  return r;
}

/** The sweep's `standing_orders` step: `failed` when a message had to be kept for want of a written entry. */
export function nightWatchStep(
  ports: (ctx: SweepContext) => Promise<NightStepPorts | null>,
  report?: (r: NightReport) => void,
): Step {
  return async (ctx) => {
    const p = await ports(ctx).catch(() => null);
    if (p === null) return "failed";
    const r = await drainNight(p, () => ctx.mayStartEffect());
    report?.(r);
    return r.failed > 0 ? "failed" : "ok";
  };
}
