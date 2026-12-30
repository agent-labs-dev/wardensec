// The single act's sweep steps (gaps). One signed act goes from the console's request to its revert through built code
// only:
//
// - **act_requests (step 10).** The console's requests of the current and the two previous UTC hours, oldest first,
//   at most ACTS_PER_SWEEP, each one not already decided. The judge (`judgeAct`) reads the fold of step 2 for the
//   roster, enablement, license and health, and step 3 for tamper. Its four answers:
//   - `refused`: one `refused` entry and the verdict object. A voided confirmation is `confirm_failed`.
//   - `pending_quorum`: one `pending_quorum` entry (its SIGN mail is the act mail's), and the CONFIRM mail once
//     (`sendConfirm`, to the confirm topic, never the pager), marked sent under `defend/confirm/<act>/sent.json`;
//     a renew or an early revert short of its quorum gets the same (`awaitQuorum`).
//   - `held`: the HOLD notice and held record (`announceHold`), written once.
//   - `passed`: a solo act that was held passes `holdGate` too (a verified cancel ends it as `cancelled`). Then the
//     caps are claimed as fixed-index slots (the manual-act hour and day, the keeper's daily standard
//     act), the live caps are judged against the ledger, and only then the `accepted` entry and the verdict are
//     written and the hands execute it, write-ahead (`executeAccepted`), each call behind the sweep's effect gate.
//   Confirmations are every filing under `console/defend/confirms/<act>/`, the per-credential directories included,
//   judged by `judgeConfirm` with its three attempt slots; cancels every filing under `console/defend/cancels/<act>/`,
//   judged by `judgeCancel`. A renew or an early-revert request is the steps below' to judge.
// - **recover (step 4).** `reconcile` over the ledger: every intent without an outcome.
// - **renewals (step 5).** A renew request naming a live act, judged against that act (`live_act`); passed, a
//   `renewed` entry moves the act's expiry to the renewal's own box from now, inside the renewal lifetime.
// - **reverts (step 6).** `revertDue`, oldest first; a keeper's signed early revert (`intent: "revert"`) through
//   `revertNow`; and any act with a `deviation` entry still live. Foreign writes are read from CloudTrail
//   (transport.ts); an unread trail only delays. Then `endingDue`: the once-only notice before a box ends (ENDING).
//
// Nothing here acts on a request it did not judge, and nothing starts an effect while the gate is shut: the steps
// still judge and write their verdicts, and the effects wait for a sweep that may start them.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { formatUtcSeconds, fromLastModified, parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import type { ObsLine } from "../obs/line.js";
import { HISTORY_MAX_BYTES } from "../rules/clauses/creation-history.js";
import { historyScopeSince } from "../rules/clauses/creation-history-scope.js";
import { familySwitchedOff } from "./actions/family.js";
import type { RefusalCode } from "./actions/table.js";
import { type DefendAuthority, protectedPins, readerOf, verifierPauseEnds } from "./authority.js";
import { actHash } from "./challenge.js";
import { CONFIRM_SLOTS_PREFIX, type ConfirmKey, judgeConfirm, sendConfirm } from "./confirm.js";
import { type MailContext, mailContext, type PagerTopic, type Signer } from "./echo.js";
import { type FilingBudget, filings, intakeRead, requestKeys, withKeeperSigs } from "./filings.js";
import { scoped } from "./hands/containment.js";
import type { IdentityRead, TrailOf } from "./hands/transport.js";
import {
  announceHold,
  cancels,
  claimKeeperAct,
  countedOf,
  type HeldRecord,
  holdGate,
  holdKey,
  judgeCancel,
  keeperCapSpent,
  readHeldRecord,
} from "./hold.js";
import { type Enablement, judgeAct } from "./judge/checks.js";
import { type CountedSig, heldRanOut, type LiveAct, type Roster } from "./judge/quorum.js";
import {
  actBodyOf,
  type DefendEntry,
  type EchoLogs,
  type EntryDraft,
  Ledger,
  type LedgerState,
  liveTargetHash,
  loadLedger,
  orderActs,
} from "./ledger.js";
import { standingFireHold } from "./license.js";
import { claimNotice } from "./notice-claim.js";
import { MAX_PEOPLE_ACTIVE } from "./parse.js";
import { openTranches, planEnvelope, planIsHash } from "./plan/execute.js";
import { MAX_FOLLOW_SPAN_S, parsePlan, type ResponsePlan } from "./plan/records.js";
import { planRefKey, refBinding } from "./plan-refs.js";
import { executeAccepted, type Hands, reconcile } from "./reconcile.js";
import { endingDue, type RevertContext, revertDue, revertNow } from "./revert.js";
import { parseActRequest } from "./signed-request.js";
import { authoriseFiringHistory } from "./standing/firing-history.js";
import { type NightScope, storeDraftManifests } from "./standing/step.js";
import type { ActForMail, ActMailPorts, MailCursor, SweepFacts } from "./steps.js";
import { claimCaps, type LiveActView, liveCapHit, renewalWithin, slotsFor } from "./store/slots.js";
import {
  CONSOLE_DEFEND_PREFIX,
  type DefendStore,
  hours,
  LEDGER_PREFIX,
  ledgerKey,
  type Read,
  verdictKey,
} from "./store.js";
import { EFFECT_CUTOFF_MS, STEP_RESERVE_MS, type Step, type SweepContext } from "./sweep.js";

type Obj = { readonly [key: string]: Json };

/** Requests parsed in one sweep, oldest first. */
export const ACTS_PER_SWEEP = 50;
/** Request objects read in one sweep at most, decided ones included: a flood of junk cannot slow a sweep. */
export const READS_PER_SWEEP = 200;
/** Only verified confirmations spend these slots. A cancel always gets its own check. */
export const FILINGS_PER_ACT = 8;
/** Hard read budget across both act and plan filings. Incomplete walks defer the affected request. */
export const FILINGS_PER_SWEEP = 200;
export const ACTS_PREFIX = `${CONSOLE_DEFEND_PREFIX}acts/`;

export type DefendHands = Hands & {
  readonly foreignWrites: RevertContext["foreignWrites"];
  readonly trailOf: TrailOf;
  /** A plan step's target identity read live (hands/transport.ts `identity`); absent, none is read. */
  readonly identity?: IdentityRead;
};

export interface ActStepPorts {
  readonly standingScope?: () => Promise<NightScope | null>;
  readonly store: DefendStore;
  readonly echo: EchoLogs;
  /**
   * The hands for one sweep, over the ledger's entries as the sweep holds them (hands/transport.ts), and the signed
   * plans the sweep holds, by hash, so a plan's steps have sessions too.
   */
  readonly hands: (
    entries: () => readonly DefendEntry[],
    plans?: (plan_hash: string) => ResponsePlan | undefined,
  ) => DefendHands;
  /** The confirm key (WD_CONFIRM_MAC_ARN) and the confirm topic. */
  readonly confirm: { readonly key: ConfirmKey; readonly topic: PagerTopic };
  /** The pager topic: HOLD notices. */
  readonly pager: PagerTopic;
  readonly hub_account_id: string;
  readonly now: () => number;
  readonly log: ObsLine;
}

/** What a warm process keeps of the ledger: entries are written once, so each is read once. */
export interface ActMemo {
  readonly entries: Map<number, DefendEntry>;
  /** Request keys read as junk or decided: write-once under COMPLIANCE lock, so never read again while listed. */
  skip: Set<string>;
  readonly invalidFilings: Set<string>;
  filingAnchor?: string;
  /** The events each ended or shut follow clause's closing check has read, by plan hash (follow/step.ts). */
  readonly closing: Map<string, Set<string>>;
}
export function newActMemo(): ActMemo {
  return { entries: new Map(), skip: new Set(), invalidFilings: new Set(), closing: new Map() };
}

function isObj(v: Json | undefined): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
const itemsOf = (body: Json | undefined): Obj[] =>
  isObj(body) && isObj(body.plan) && Array.isArray(body.plan.items) ? (body.plan.items.filter(isObj) as Obj[]) : [];

/** An act's box: its shortest item's, since the ledger keeps one expiry per act (no item outlives its signed box). */
const boxMs = (body: Obj): number => Math.min(...itemsOf(body).map((i) => Number(i.time_box_s ?? 0) * 1000)) || 0;

/** The hour directories a sweep lists: the current UTC hour and the two before it. */
export function requestHours(ms: number): readonly string[] {
  return hours(ACTS_PREFIX, ms).reverse();
}

/**
 * The ledger keys a concurrent wake wrote since the tamper step, merged into the listing: never cleared (a null
 * listing closes the effect gate), and a tampered key among them still closes it. Always before a ledger load, so
 * the entries a sweep counts live from are the loaded tip's own, never an older listing's.
 */
export async function refreshLedgerListing(store: DefendStore, facts: SweepFacts): Promise<void> {
  if (facts.listing === null) return;
  const scan = await store.scan([LEDGER_PREFIX]).catch(() => null);
  if (scan === null || facts.listing === null) return;
  if (scan.tampered.length > 0) facts.tampered = true;
  facts.listing = new Set([...facts.listing, ...scan.keys]);
}

async function readEntries(
  store: DefendStore,
  memo: ActMemo,
  facts: SweepFacts,
  tipSeq?: number,
): Promise<DefendEntry[]> {
  const listed = facts.listing ?? (await store.scan([LEDGER_PREFIX])).keys;
  // With a loaded tip, every sequence up to it is read by its own key: the entries are that exact snapshot, even
  // where a concurrent wake appended after the listing was taken. A sequence the load folded but cannot be read
  // back fails the open, never counts as absent.
  const keys =
    tipSeq === undefined
      ? listed
      : new Set([...listed, ...Array.from({ length: tipSeq + 1 }, (_, seq) => ledgerKey(seq))]);
  for (const k of keys) {
    if (!k.startsWith(LEDGER_PREFIX)) continue;
    const seq = Number(/([0-9]{12})\.json$/.exec(k)?.[1] ?? Number.NaN);
    if (!Number.isSafeInteger(seq) || memo.entries.has(seq)) continue;
    const r = await store.read(k);
    const p = r.state === "present" ? parseCanonical(r.text) : null;
    if (p === null || !p.ok || !isObj(p.value)) throw new RangeError("ledger entry unreadable");
    memo.entries.set(seq, p.value as DefendEntry);
  }
  const all = [...memo.entries.values()].sort((a, b) => a.seq - b.seq);
  return tipSeq === undefined ? all : all.filter((e) => e.seq <= tipSeq);
}

interface Listed {
  readonly key: string;
  readonly stored: string;
  readonly lm: number;
  readonly hash: string;
  readonly body: Obj;
}

/** One sweep's shared state between the act steps (and the hold and confirmation steps). */
export interface ActSweep {
  ledger: Ledger;
  entries: DefendEntry[];
  hands: DefendHands;
  requests: Listed[] | null;
  readonly filings: FilingBudget;
  /** The signed plans this sweep holds, by plan hash, each hashed again at load (plan/execute.ts planIsHash). */
  readonly plans: Map<string, ResponsePlan>;
  readonly allowFiring: (entry: DefendEntry) => Promise<boolean>;
  /** Whether nothing new may start now, by the authority and the ledger as last read (reconcile.ts). */
  readonly startsBarred: () => boolean;
}

/** Where the verifier keeps the plans it built (steps-plans.ts), by plan id. */
export const planKey = (plan_id: string): string => `defend/plans/${plan_id}.json`;

/**
 * The plan a ledger's `plan_accepted` names, from the verifier's own copy: read under the tamper rule, read by the
 * record reader, and hashed again. Null when it cannot be read now or is not the hash's.
 */
export async function loadPlan(store: DefendStore, plan_id: string, plan_hash: string): Promise<ResponsePlan | null> {
  if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(plan_id)) return null;
  const r = await store.read(planKey(plan_id));
  if (r.state !== "present") return null;
  const p = parsePlan(r.text);
  return p.ok && planIsHash(p.value, plan_hash) ? p.value : null;
}

/**
 * The plans the ledger has taken whose steps may still need the hands: a tranche open, or a step live; and any taken
 * within the longest follow window, whose signed follow clause may still be armed.
 */
async function heldPlans(
  store: DefendStore,
  entries: readonly DefendEntry[],
  live: ReadonlySet<string>,
  now: number,
): Promise<Map<string, ResponsePlan>> {
  const open = new Set(openTranches(entries).map((t) => t.plan_hash));
  const out = new Map<string, ResponsePlan>();
  for (const e of entries) {
    const h = String(e.act_hash ?? "");
    if (e.kind !== "plan_accepted" || !isObj(e.plan) || out.has(h)) continue;
    const armed = now - Date.parse(String(e.at)) <= MAX_FOLLOW_SPAN_S * 1000;
    if (!open.has(h) && !live.has(h.slice(0, 12)) && !armed) continue;
    const plan = await loadPlan(store, String(e.plan.plan_id), h).catch(() => null);
    if (plan !== null) out.set(h, plan);
  }
  return out;
}

/** The ledger's entries as this sweep holds them: those read at its start, then every one appended since. */
export function entriesNow(s: ActSweep): DefendEntry[] {
  return [...s.entries];
}

/** Defend's signed state for these items, with the pause the verifier itself recorded after a wrong write. */
export function enablementNow(a: DefendAuthority, ledger: LedgerState, items: readonly Obj[]): Enablement {
  return {
    ...a.enablement,
    ...(familySwitchedOff(a.action_classes, items) ? { classes: [] } : {}),
    paused: a.enablement.paused || ledger.paused !== null,
  };
}

/**
 * Whether a signed `defend.resume` ends the ledger's own pause: signed after the newest wrong write (one found under a
 * pause records no second pause), in effect, and past the longer lock a resume after the verifier's pause waits. The
 * fold cannot apply that lock, because it never reads this ledger. A pause a keeper signed is separate, and still
 * stands or ends in the fold.
 */
export function resumedNow(facts: SweepFacts, entries: readonly DefendEntry[], now: number): boolean {
  const wrong = (e: DefendEntry) => e.kind === "paused" || e.kind === "deviation";
  const paused = entries.reduce((ms, e) => (wrong(e) ? Date.parse(String(e.at)) : ms), Number.NaN);
  if (facts.served === null || facts.authority?.health !== "healthy" || Number.isNaN(paused)) return false;
  return now >= (verifierPauseEnds(facts.served, paused) ?? Infinity);
}

/**
 * Whether nothing new may start: the adopted release is not the one running, the authority is not healthy, or Defend is
 * not enabled or is paused, by a signature or by the verifier itself. An accepted item with no proven change then makes
 * no forward call: it runs only if that ends inside its ten-minute forward window, else it ends and its mail says to
 * sign again. An item that changed something finishes its other steps, so none is left half applied. Undo always runs.
 */
function startsNothing(facts: SweepFacts): boolean {
  const a = facts.authority;
  const on = a?.health === "healthy" && a.enablement.state === "enabled" && !a.enablement.paused;
  return facts.build === null || !on || (facts.ledger?.paused ?? null) !== null;
}

/** What the act steps share with the steps: the sweep's one ledger, and the revert engine's context. */
export interface ActShared {
  readonly open: () => Promise<ActSweep | null>;
  /** Drops a stopped ledger and opens a fresh one on the stored tip; a live ledger is returned as it stands. */
  readonly reopen: () => Promise<ActSweep | null>;
  readonly revertCtx: (s: ActSweep, ctx: SweepContext) => RevertContext;
}

/** The act steps. Each opens the sweep's ledger on first use; a sweep with no anchor or build appends nothing. */
export function actSteps(
  p: ActStepPorts,
  facts: SweepFacts,
  memo: ActMemo,
): { recover: Step; renewals: Step; reverts: Step; act_requests: Step; shared: ActShared } {
  let sweep: Promise<ActSweep | null> | null = null;
  const build = (): Promise<ActSweep | null> =>
    (async () => {
      // The listing first, the load second, the entries read through that load's tip: one exact snapshot.
      await refreshLedgerListing(p.store, facts);
      const loaded = await loadLedger(p.store, facts.ledger ?? undefined);
      if (!loaded.ok) return null;
      const entries = await readEntries(p.store, memo, facts, loaded.state.tip?.seq ?? -1);
      // Every entry carries the authority head it was made under: the fold's, else the newest one recorded.
      const a = facts.authority?.anchor ?? null;
      const newest = entries[entries.length - 1];
      const last = newest?.authority_anchor;
      const anchor =
        a !== null
          ? { head: a.head_hash, hash: a.head_hash, count: a.mailbox_seen, seq: a.head_seq }
          : isObj(last)
            ? (last as unknown as { head: string; hash: string; count: number; seq: number })
            : null;
      // A release is adopted before its stack step replaces this verifier. Until then what is live is still undone,
      // renewed and checked, under the newest build the ledger names. The steps that take new acts stay shut.
      const verifier_build = facts.build ?? newest?.verifier_build;
      if (anchor === null || typeof verifier_build !== "string") return null;
      facts.ledger = loaded.state;
      const ledger = new Ledger({
        store: p.store,
        loaded,
        echo: p.echo,
        verifier_build,
        authority_anchor: anchor,
        now: p.now,
        onAppend: (e) => {
          facts.ledger = ledger.state;
          entries.push(e);
          memo.entries.set(e.seq, e);
        },
      });
      if (!a || memo.filingAnchor !== a.head_hash) memo.invalidFilings.clear();
      memo.filingAnchor = a?.head_hash;
      const filings: FilingBudget = {
        remaining: FILINGS_PER_SWEEP,
        invalid: memo.invalidFilings,
        failed: new Set(),
        timeLeft: () => true,
      };
      const live = new Set([...ledger.state.active.values()].map((a) => a.act12));
      const plans = await heldPlans(p.store, entries, live, p.now());
      const hands = p.hands(
        () => entriesNow(s),
        (h) => plans.get(h),
      );
      const since = facts.served && facts.config ? historyScopeSince(facts.served, facts.config, p.now()) : null;
      const allowFiring = async (entry: DefendEntry) =>
        !standingFireHold(facts.authority?.license, p.now()) &&
        authoriseFiringHistory(
          async (key) => {
            const read = await p.store.read(key, HISTORY_MAX_BYTES);
            return read.state === "present" ? read.text : null;
          },
          entry,
          facts.served?.defend_orders.find((o) => o.body_sha256 === entry.order)?.order,
          facts.config?.scope.accounts.includes(String((entry.event as Obj)?.account)) ? since : null,
          protectedPins(facts.authority),
          undefined,
          p.standingScope && { scope: p.standingScope, manifests: storeDraftManifests(p.store), now: p.now },
        );
      const startsBarred = () => startsNothing(facts);
      const s: ActSweep = { ledger, entries, hands, requests: null, filings, plans, allowFiring, startsBarred };
      return s;
    })();
  // A ledger that lost its race appends nothing more, so the next open rebuilds on the stored tip: the listing is
  // refreshed first (merged, never cleared, so the effect gate stays as the tamper step left it), and with it the
  // concurrent wake's entries are read and counted live. Caps are judged again on that fresh tip, never replayed.
  const reopen = async (): Promise<ActSweep | null> => {
    const held = sweep === null ? null : await sweep;
    if (held !== null && !held.ledger.stopped) return held;
    // build() refreshes the listing before it loads: the reopened ledger's entries are its tip's exact snapshot.
    if (held !== null) await refreshLedgerListing(p.store, facts);
    sweep = build();
    return sweep;
  };
  const open = async (): Promise<ActSweep | null> => {
    if (sweep !== null) {
      const held = await sweep;
      if (held === null || !held.ledger.stopped) return held;
      return reopen();
    }
    sweep = build();
    return sweep;
  };
  const append = async (s: ActSweep, draft: EntryDraft): Promise<DefendEntry | null> => {
    const r = await s.ledger.append(draft);
    return r.ok ? r.entry : null;
  };
  const env = () => ({ instance_id: facts.served?.install?.instance_id ?? "", hub_account_id: p.hub_account_id });
  const mail = () => mailContext(facts.served);
  const nowOf = () => {
    const t = Math.floor(p.now() / 1000) * 1000;
    return { early: t, late: t };
  };
  const decided = (s: ActSweep, h: string): boolean => s.ledger.state.decided.has(h);
  const verdict = async (
    hash: string,
    v: "accepted" | "refused" | "drill_passed",
    ctx: SweepContext,
    why?: RefusalCode,
  ) => {
    const at = formatUtcSeconds(nowOf().early);
    await p.store.putOnce(
      verdictKey(hash),
      canon({ v: 1, act_hash: hash, verdict: v, at, ...(why === undefined ? {} : { why }) }),
    );
    if (v !== "drill_passed") ctx.tally.verdict(v);
  };
  const refuse = async (s: ActSweep, l: Listed, why: RefusalCode, ctx: SweepContext): Promise<void> => {
    // (4): the refusal embeds the request when it parses, so the scanner can judge it again.
    const parsed = parseActRequest(l.stored);
    const request = parsed.ok ? (parseUnknown(l.stored) as Obj) : undefined;
    await append(s, { kind: "refused", act_hash: l.hash, refusal: why, ...(request === undefined ? {} : { request }) });
    await verdict(l.hash, "refused", ctx, why);
  };

  /**
   * The requests listed this sweep, read and hashed: at most ACTS_PER_SWEEP undecided ones, those a roster credential
   * signed first, then oldest first. Each hour, oldest first, reads its share of READS_PER_SWEEP plus what the hours
   * before it left; a key read as junk or decided is skipped while it stays listed. A flood in one hour never hides
   * another hour's requests, and one in the same hour only for as many sweeps as its size over the share.
   */
  async function requests(s: ActSweep): Promise<Listed[]> {
    if (s.requests !== null) return s.requests;
    const out: (Listed & { signed: boolean })[] = [];
    const hours = [...requestHours(p.now())].reverse();
    const keys = await requestKeys(p.store, hours, s.filings, p.log);
    memo.skip = new Set(keys.filter((k) => memo.skip.has(k)));
    const creds = new Set(facts.authority?.roster.keepers.flatMap((k) => k.credentials.map((c) => c.credential_id)));
    let budget = 0;
    for (const h of hours) {
      budget += Math.floor(READS_PER_SWEEP / hours.length);
      for (const key of keys.filter((k) => k.startsWith(h) && !memo.skip.has(k))) {
        if (budget <= 0) break;
        budget -= 1;
        if (!s.filings.timeLeft()) {
          s.filings.failed.add(h);
          break;
        }
        const r = await intakeRead(p.store, key, s.filings);
        if (!r) continue;
        const parsed = r.state === "present" && r.lm !== undefined ? parseCanonical(r.text) : null;
        const v = parsed?.ok && isObj(parsed.value) ? parsed.value : null;
        const hash = v !== null && isObj(v.body) ? actHash(canon(v.body)) : null;
        if (hash === null || r.state !== "present" || r.lm === undefined || !isObj(v?.body) || decided(s, hash)) {
          memo.skip.add(key);
          continue;
        }
        const result = await intakeRead(p.store, verdictKey(hash), s.filings);
        if (!result) continue;
        if (result.state !== "absent") {
          memo.skip.add(key);
          continue;
        }
        const sigs = Array.isArray(v.sigs) ? v.sigs : [];
        const signed = sigs.some((x) => isObj(x) && typeof x.credential_id === "string" && creds.has(x.credential_id));
        out.push({ key, stored: r.text, lm: r.lm, hash, body: v.body, signed });
      }
    }
    out.sort((a, b) => Number(b.signed) - Number(a.signed) || a.lm - b.lm || (a.key < b.key ? -1 : 1));
    s.requests = out.slice(0, ACTS_PER_SWEEP);
    return s.requests;
  }

  async function withActSigs(l: Listed, roster: Roster, held: HeldRecord | null) {
    const parsed = parseActRequest(l.stored);
    if (!parsed.ok) return l.stored;
    const { body, body_c14n } = parsed.value;
    const sigs = await withKeeperSigs(
      p.store,
      `${CONSOLE_DEFEND_PREFIX}sigs/${l.hash}/`,
      parsed.value.sigs,
      roster,
      {
        tag: "WDD1",
        body_c14n,
        created_ms: Date.parse(String(body.created)),
        last_modified_ms: l.lm,
        cls: body.class === "critical" ? "critical" : "standard",
        renew: body.intent === "renew",
        solo: body.class === "standard" && body.intent === "apply",
        ...(held ? { counted: countedOf(held) } : {}),
      },
      Date.parse(String(body.not_after)),
    );
    return canon({ body, sigs });
  }

  /** The live act a reference names, including a signed plan's current envelope. */
  function liveOf(s: ActSweep, l: Listed): (LiveAct & { plan: boolean }) | null {
    const ref = l.body.act_ref;
    const intent = l.body.intent;
    if (typeof ref !== "string" || (intent !== "renew" && intent !== "revert")) return null;
    const entries = entriesNow(s);
    const start = entries.find((e) => e.act_hash === ref && (e.kind === "plan_accepted" || actBodyOf(e) !== null));
    const started_ms = parseUtcSeconds(String(start?.at));
    if (start === undefined || started_ms === null) return null;
    const bridge = entries.reverse().find((e) => e.act_hash === ref && e.kind === "renewed" && e.bridge === true);
    const last_bridge_ms = parseUtcSeconds(String(bridge?.at));
    if (start.kind === "plan_accepted") {
      const env = planEnvelope(s.ledger.state, ref, intent);
      return env === null ? null : { cls: env.class, started_ms, last_bridge_ms, plan: true };
    }
    if (![...s.ledger.state.active.values()].some((a) => ref.startsWith(a.act12))) return null;
    const cls = actBodyOf(start)?.class === "critical" ? "critical" : "standard";
    return { cls, started_ms, last_bridge_ms, plan: false };
  }

  /** Judges one request against the fold, its confirmations, its cancels and hold. */
  async function judge(s: ActSweep, l: Listed, live: LiveAct | null) {
    const a = facts.authority;
    if (a === null) return null;
    const held = await p.store
      .read(holdKey(l.hash))
      .then((r) => (r.state === "present" ? readHeldRecord(r.text) : null));
    const notAfter = parseUtcSeconds(String(l.body.not_after)) ?? 0;
    const pending = (h: string) =>
      h === l.hash && !decided(s, h) && (l.body.intent === "apply" || l.body.drill !== true)
        ? {
            act_hash: h,
            not_after_ms: notAfter,
            signed_ms: l.lm,
            renew: l.body.intent === "renew",
          }
        : null;
    const attempts = {
      putIfAbsent: async (key: string, b: string) => (await p.store.putOnce(key, b)) === "written",
      get: (key: string) => p.store.read(key).then((r) => (r.state === "present" ? r.text : null)),
    };
    const confirmations = [];
    let voided = false;
    const notice = held?.act_hash === l.hash ? Date.parse(held.notice_at) : null;
    for await (const f of filings(p.store, l.hash, a.roster, "confirm", s.filings)) {
      // Revalidate the confirmation that started a hold as of its notice. Later filings still face the live clock.
      // The act itself, cancellation and the remaining execution grace always use the current sweep.
      const now =
        notice !== null && f.last_modified_ms <= notice && notice <= notAfter
          ? { early: notice, late: notice }
          : nowOf();
      const c = { ...f, now, env: env(), roster: a.roster };
      const v = await judgeConfirm({ ...c, pending, key: p.confirm.key, attempts });
      if (v.outcome === "refused") f.discard(v.why);
      if (v.outcome === "accepted") {
        confirmations.push(v.confirm);
        if (confirmations.length === FILINGS_PER_ACT) break;
      }
      // The attempt slots are spent: the act is void, and no later filing is read.
      voided ||= v.outcome === "voided";
      if (voided) break;
    }
    let cancelled = false;
    for await (const f of filings(p.store, l.hash, a.roster, "cancel", s.filings)) {
      const w = (h: string) => pending(h) !== null;
      const c = judgeCancel({ ...f, env: env(), roster: a.roster, waiting: w });
      if (c.outcome === "refused") f.discard(c.why);
      cancelled = cancels([c], l.hash);
      if (cancelled) break;
    }
    const read = facts.served === null ? null : readerOf(facts.served);
    const seen = new Set(facts.listing ?? []);
    const undoable = l.body.intent === "revert";
    const j = judgeAct({
      stored: await withActSigs(l, a.roster, held),
      last_modified_ms: l.lm,
      now: nowOf(),
      env: env(),
      license: () => a.license,
      enablement: enablementNow(a, s.ledger.state, itemsOf(l.body)),
      replay: { verdict_exists: () => false, decided: (h) => decided(s, h) },
      // An adopted release this verifier does not run yet leaves the fold whole: a signed undo is still judged on it.
      fold: { state: undoable && a.fault === "kernel_not_adopted" ? "healthy" : a.health, tampered: facts.tampered },
      roster: a.roster,
      confirmations,
      cancelled,
      live_act: live,
      // Only an act judged before (held, or pending its quorum) has counted; a first sight past not_after is expired.
      ...(held?.act_hash === l.hash
        ? { counted: countedOf(held), held_until_ms: Date.parse(held.hold_until) }
        : s.entries.some((e) => e.kind === "pending_quorum" && e.act_hash === l.hash)
          ? { counted: new Map() }
          : {}),
      ...(read === null
        ? {}
        : { keeper_cap_spent: (k: string) => keeperCapSpent(seen, k, fromLastModified(l.lm), read) }),
    });
    return { j, held, voided, cancelled };
  }

  type Judged = NonNullable<Awaited<ReturnType<typeof judge>>>;
  /**
   * Around check 8, for every intent: a `held` act's HOLD notice and record once; a passed act with a solo hold runs
   * only once its record exists and `holdGate` says so. A solo act first judged past its hold's end has never been
   * announced: its hold is announced now and counted from the notice, so it never runs unannounced or uncancellable.
   */
  async function gated(s: ActSweep, l: Listed, r: Judged, ctx: SweepContext): Promise<boolean> {
    const { j, held } = r;
    if (j.outcome !== "held" && j.outcome !== "passed") return false;
    const passed = j.outcome === "passed" ? j : null;
    const hold_s = (passed === null ? j.hold_s : passed.hold_s) ?? 0;
    if (hold_s > 0 && held === null) {
      const until_ms = passed === null && "until_ms" in j ? j.until_ms : nowOf().early;
      const a = { body_c14n: canon(l.body), act_hash: l.hash, signers: j.signers, until_ms, hold_s, now: nowOf() };
      await announceHold({ now: p.now, store: p.store, topic: p.pager, mail: mail() }, a);
      return false;
    }
    if (passed === null) return false;
    if (!passed.solo || held === null) return true;
    const notAfter = parseUtcSeconds(String(l.body.not_after)) ?? 0;
    const gate = { act_hash: l.hash, record: held, not_after_ms: notAfter, now: nowOf(), cancelled: r.cancelled };
    const g = holdGate(gate);
    if (g === "execute") return true;
    if (g !== "wait") await refuse(s, l, g === "cancelled" ? "cancelled" : "expired", ctx);
    return false;
  }

  /**
   * Every keeper-signed act signs the verifier's own answer to a console request (plan-refs.ts): the embedded plan is
   * that answer byte for byte, for the same ref, intent and class, and a plan's steps live now were all live when it was
   * answered. A new act's items are the plan builder's (`answerApply`), so its plan-time checks cannot be signed around.
   */
  async function bound(s: ActSweep, l: Listed): Promise<RefusalCode | null> {
    const id = isObj(l.body.plan) ? String(l.body.plan.plan_id) : "";
    if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(id)) return "plan_unknown";
    const text = async (k: string) => p.store.read(k).then((r) => (r.state === "present" ? r.text : null));
    const ref = l.body.act_ref;
    const plan =
      typeof ref === "string" && l.body.intent !== "apply"
        ? planEnvelope(s.ledger.state, ref, l.body.intent as "renew" | "revert")
        : null;
    const taken = s.entries.some((e) => e.kind === "plan_accepted" && e.act_hash === ref);
    return refBinding(
      l.body,
      { plan: await text(planKey(id)), ref: await text(planRefKey(id)) },
      taken ? (plan?.items ?? []) : null,
    );
  }

  /**
   * A signed request short of its quorum, of any intent (including undo or renewal): one `pending_quorum` entry,
   * and the CONFIRM mail once for the request's own body, to the confirm topic, marked sent under
   * `defend/confirm/<act>/sent.json`. Its four words are judged by `judge` on a later sweep.
   */
  async function awaitQuorum(s: ActSweep, l: Listed, by: readonly CountedSig[]): Promise<void> {
    if (!s.entries.some((e) => e.kind === "pending_quorum" && e.act_hash === l.hash)) {
      await append(s, { kind: "pending_quorum", act_hash: l.hash });
    }
    const sent = `${CONFIRM_SLOTS_PREFIX}${l.hash}/sent.json`;
    if ((await p.store.read(sent)).state !== "absent") return;
    const signers: Signer[] = by.map((x) => ({ keeper: x.keeper_id, key_class: x.key_class }));
    const out = await sendConfirm(
      { ...p.confirm, ...mail() },
      { body_c14n: canon(l.body), signers, valid_until: String(l.body.not_after), signed_ms: l.lm, sent_ms: p.now() },
    );
    if (out.outcome === "sent") await p.store.putOnce(sent, canon({ v: 1, kind: "confirm_sent", act_hash: l.hash }));
  }

  /** A renew or revert request judged against the act it names, through its hold: passed, or waiting, or decided. */
  async function passedRef(s: ActSweep, l: Listed, ctx: SweepContext) {
    ctx.tally.actSeen();
    const unbound = await bound(s, l);
    if (unbound !== null) {
      await refuse(s, l, unbound, ctx);
      return null;
    }
    // A plan's envelope act is signed at the envelope's own class, or it names something else than the plan holds.
    const live = liveOf(s, l);
    if (live === null || (live.plan && l.body.class !== live.cls)) {
      await refuse(s, l, "bad_ref", ctx);
      return null;
    }
    const r = await judge(s, l, live);
    if (r === null) return null;
    if (r.voided || r.j.outcome === "refused") {
      await refuse(s, l, r.voided ? "confirm_failed" : (r.j as { why: RefusalCode }).why, ctx);
      return null;
    }
    if (r.j.outcome === "pending_quorum") {
      await awaitQuorum(s, l, r.j.signers);
      return null;
    }
    return (await gated(s, l, r, ctx)) && r.j.outcome === "passed" ? { ...r.j, live } : null;
  }

  /** The people's live acts by act, each with its account and its items' target hashes (as the fold keeps them). */
  function liveViews(s: ActSweep): LiveActView[] {
    const by = new Map<string, LiveActView>();
    const orders = orderActs(entriesNow(s));
    for (const a of s.ledger.state.active.values()) {
      if (orders.has(a.act12)) continue;
      const acc = entriesNow(s).find((e) => String(e.act_hash).startsWith(a.act12) && actBodyOf(e) !== null);
      const account = String(
        (itemsOf(acc === undefined ? undefined : (actBodyOf(acc) ?? undefined))[0]?.target as Obj | undefined)
          ?.account ?? "",
      );
      const v = by.get(a.act12) ?? { cls: a.class === "critical" ? "critical" : "standard", account, targets: [] };
      by.set(a.act12, { ...v, targets: [...v.targets, a.target_sha256] });
    }
    return [...by.values()];
  }

  /** Step 10's handling of one new act. */
  async function newAct(s: ActSweep, l: Listed, ctx: SweepContext): Promise<void> {
    const r = await judge(s, l, null);
    const a = facts.authority;
    if (r === null || a === null) return;
    const { j } = r;
    // Three wrong confirmations void the act, whatever else the judge would say of it.
    if (r.voided || j.outcome === "refused")
      return refuse(s, l, r.voided ? "confirm_failed" : (j as { why: RefusalCode }).why, ctx);
    // Signed, so judged against the verifier's answer before any mail, hold or slot: a plan it did not build is refused.
    const unbound = await bound(s, l);
    if (unbound !== null) return refuse(s, l, unbound, ctx);
    const scope = facts.config?.scope;
    if (
      !scope ||
      itemsOf(l.body).some((i) => !isObj(i.target) || !scoped(i.target, new Set(scope.accounts), scope.clusters))
    )
      return refuse(s, l, "not_allowed", ctx);
    if (j.outcome === "pending_quorum") return awaitQuorum(s, l, j.signers);
    if (!(await gated(s, l, r, ctx)) || j.outcome !== "passed") return;
    // A dry run is checked and authorised for real and changes nothing: no slot, no hand, a `drill_passed` verdict.
    if (l.body.drill === true) {
      if ((await append(s, { kind: "drill_passed", act_hash: l.hash, drill: true })) === null) return;
      return verdict(l.hash, "drill_passed", ctx);
    }
    // The caps, judged and claimed before anything is written: a hit refuses the act; slots taken stay spent.
    const items = itemsOf(l.body);
    const targets = items.map((item) => liveTargetHash(item.target ?? null));
    const next: LiveActView = {
      cls: l.body.class === "critical" ? "critical" : "standard",
      account: String((items[0]?.target as Obj | undefined)?.account ?? ""),
      targets,
    };
    const live = liveViews(s);
    const people = live.reduce((n, v) => n + v.targets.length, 0) + targets.length > MAX_PEOPLE_ACTIVE;
    const liveHit = people ? "live_acts" : liveCapHit(live, next, a.limits);
    if (liveHit !== null) return refuse(s, l, liveHit === "live_acts_per_target" ? "target_busy" : "blast_cap", ctx);
    const at = fromLastModified(l.lm);
    // Every slot this act claims names the act in its body, claimed by put-if-absent: an overlapping or retried
    // judgement of the same act reads the slot it already holds back as its own and spends nothing again, and no
    // other act's slot is ever taken for its own. The claim is reconciled by the slot itself, before any new spend.
    const actSlotText = canon({ v: 1, kind: "slot", act: l.hash });
    const slots = {
      putIfAbsent: async (k: string): Promise<boolean> => {
        if ((await p.store.putOnce(k, actSlotText)) === "written") return true;
        const held = await p.store.read(k);
        return held.state === "present" && held.text === actSlotText;
      },
    };
    // Losing the last keeper slot sends the act back for a hold without spending a manual slot.
    if (j.hold_s === 0 && l.body.class !== "critical" && facts.served !== null && j.keepers.length === 1) {
      if (!(await claimKeeperAct(slots, j.keepers[0] as string, at, readerOf(facts.served))).ok) return;
    }
    const claim = await claimCaps(slots, slotsFor({ kind: "manual_act" }, at, a.limits));
    if (!claim.ok) return claim.reason === "cap_hit" ? refuse(s, l, "rate_limited", ctx) : undefined;
    const notAfter = parseUtcSeconds(String(l.body.not_after)) ?? 0;
    const hold = j.solo ? r.held : null;
    if (hold ? heldRanOut(Date.parse(hold.hold_until), notAfter, { late: p.now() }) : p.now() >= notAfter)
      return refuse(s, l, "expired", ctx);
    const acc = await append(s, {
      kind: "accepted",
      act_hash: l.hash,
      request: { body: j.request.body, sigs: [...j.request.sigs] },
      matches_suggestion: j.matches_suggestion,
      expires_at: formatUtcSeconds(nowOf().early + boxMs(l.body)),
      t: { judge_ms: 0, hands_ms: 0, read_back_ms: null },
    });
    if (acc === null) return;
    await verdict(l.hash, "accepted", ctx);
    await executeAccepted(
      { ledger: s.ledger, hands: s.hands, now: p.now, mayStartEffect: ctx.mayStartEffect, initialHold: hold },
      acc,
    );
  }

  const guarded =
    (f: (s: ActSweep, ctx: SweepContext) => Promise<void>, intake = false): Step =>
    async (ctx) => {
      const s = intake && facts.build === null ? null : await open();
      if (s === null) return facts.authority?.health === "healthy" ? "failed" : "ok";
      await f(s, ctx);
      return s.ledger.stopped || (intake && s.filings.failed.size) ? "failed" : "ok";
    };
  const revertCtx = (s: ActSweep, ctx: SweepContext): RevertContext => ({
    ledger: s.ledger,
    hands: s.hands,
    now: p.now,
    mayStartEffect: ctx.mayStartEffect,
    renewalPending: async (act_hash, expires_at) => {
      const end = parseUtcSeconds(expires_at) ?? 0;
      return (await requests(s)).some(
        (l) => l.body.intent === "renew" && l.body.act_ref === act_hash && l.lm < end && !s.filings.failed.has(l.hash),
      );
    },
    foreignWrites: s.hands.foreignWrites,
  });
  async function eachRequest(s: ActSweep, intent: string, ctx: SweepContext, run: (l: Listed) => Promise<void>) {
    // Reserve time for automatic cleanup even when a pending renewal or signed undo needs many reads.
    const until =
      intent === "apply"
        ? EFFECT_CUTOFF_MS
        : Math.min(ctx.elapsed() + STEP_RESERVE_MS, EFFECT_CUTOFF_MS - STEP_RESERVE_MS);
    s.filings.timeLeft = () => ctx.elapsed() < until;
    for (const l of await requests(s)) {
      if (l.body.intent !== intent || s.filings.failed.has(l.hash)) continue;
      try {
        if (!s.filings.timeLeft()) throw new RangeError("request time exhausted");
        await run(l);
      } catch (error) {
        if (s.ledger.stopped) throw error;
        s.filings.failed.add(l.hash);
      }
    }
  }

  return {
    recover: guarded(async (s, ctx) => {
      if (s.ledger.state.paused !== null && ctx.mayStartEffect() && resumedNow(facts, entriesNow(s), p.now()))
        await append(s, { kind: "resumed" });
      await reconcile(
        {
          ledger: s.ledger,
          hands: s.hands,
          now: p.now,
          mayStartEffect: ctx.mayStartEffect,
          allowFiring: s.allowFiring,
          startsBarred: s.startsBarred,
          async acceptedHold(v) {
            const key = holdKey(v.act_hash);
            if (!facts.listing?.has(key) || v.warrantEnd === undefined) return null;
            const r = await p.store.read(key).catch(() => null);
            const record = r?.state === "present" ? readHeldRecord(r.text) : null;
            if (!record || !record.hold_s || Date.parse(record.notice_at) > v.warrantEnd) return null;
            const now = { early: v.accepted_ms, late: v.accepted_ms };
            // The accepted entry proves cancellation was checked. Recover only inside that same hold's deadline.
            return holdGate({ act_hash: v.act_hash, record, not_after_ms: v.warrantEnd, now, cancelled: false }) ===
              "execute"
              ? record
              : null;
          },
        },
        entriesNow(s),
      );
    }),
    renewals: guarded(async (s, ctx) => {
      await eachRequest(s, "renew", ctx, async (l) => {
        // No fold served, so no roster or license to judge a signature on: the request waits, it is not refused.
        if (facts.served === null) return;
        const passed = await passedRef(s, l, ctx);
        if (passed === null || facts.authority === null) return;
        const end = nowOf().early + boxMs(l.body);
        if (!renewalWithin(passed.live.started_ms, end, facts.authority.limits)) {
          return refuse(s, l, "renewal_cap", ctx);
        }
        const entry = await append(s, {
          kind: "renewed",
          act_hash: String(l.body.act_ref),
          expires_at: formatUtcSeconds(end),
          bridge: passed.bridge ? true : undefined,
          request_hash: l.hash,
        });
        if (entry !== null) await verdict(l.hash, "accepted", ctx);
      });
    }),
    reverts: guarded(async (s, ctx) => {
      // A keeper's signed early revert, judged like any act; passed, every live item of the act it names is undone.
      await eachRequest(s, "revert", ctx, async (l) => {
        // No adopted build and no whole fold to judge a signature on: the request waits, it is not refused.
        if (facts.build === null && facts.authority?.fault !== "kernel_not_adopted") return;
        if (!(await passedRef(s, l, ctx))) return;
        if (await append(s, { kind: "revert_accepted", act_hash: String(l.body.act_ref), request_hash: l.hash }))
          await verdict(l.hash, "accepted", ctx);
      });
      const entries = entriesNow(s);
      const ctxRevert = revertCtx(s, ctx);
      const deviations = new Set(entries.filter((e) => e.kind === "deviation").map((e) => String(e.act_hash)));
      for (const h of deviations) {
        if ([...s.ledger.state.active.values()].some((a) => a.act12 === h.slice(0, 12))) {
          await revertNow(ctxRevert, entriesNow(s), h);
        }
      }
      await revertDue(ctxRevert, entriesNow(s));
      await endingDue(ctxRevert, entriesNow(s));
    }),
    act_requests: guarded(async (s, ctx) => {
      await eachRequest(s, "apply", ctx, async (l) => {
        ctx.tally.actSeen();
        await newAct(s, l, ctx);
      });
    }, true),
    shared: Object.freeze({ open, reopen, revertCtx }),
  };
}

// ---- the act mail's ports (its cursor, entries and act lookup over the verifier's own store)

/** Where the mail cursor's write-once markers live: one per ledger seq handled, and `start` before the first entry. */
export const MAIL_CURSOR_PREFIX = "defend/notices/mail/";

/**
 * The act mail's cursor as write-once markers (the bucket admits no overwrite under `defend/`): the cursor is the
 * highest seq marked. On a fresh install, before the ledger holds anything, a `start` marker stands for "before seq
 * 0", so the very first entry is mailed; with entries and no marker at all (an upgrade), the history is not mailed.
 */
export function mailCursor(store: DefendStore, ledgerEmpty: () => Promise<boolean>, now: () => number): MailCursor {
  const key = (seq: number) => `${MAIL_CURSOR_PREFIX}${String(seq).padStart(12, "0")}.json`;
  return {
    async read() {
      const keys = (await store.scan([MAIL_CURSOR_PREFIX])).keys;
      let best: number | null = null;
      for (const k of keys) {
        const n = Number(/([0-9]{12})\.json$/.exec(k)?.[1] ?? Number.NaN);
        if (Number.isSafeInteger(n) && (best === null || n > best)) best = n;
      }
      if (best !== null) return best;
      if (keys.includes(`${MAIL_CURSOR_PREFIX}start.json`)) return -1;
      if (await ledgerEmpty()) {
        await store.putOnce(`${MAIL_CURSOR_PREFIX}start.json`, canon({ v: 1, kind: "mail_cursor", start: true }));
        return -1;
      }
      return null;
    },
    async deliver(seq, send) {
      const prefix = `${MAIL_CURSOR_PREFIX}attempts/${seq}/`;
      const attempt = await claimNotice(store, prefix, now());
      if (!attempt) return "busy";
      if ((await store.read(key(seq))).state !== "absent") return "busy";
      const result = await send();
      if (result === "ok") await this.write(seq);
      else await store.putOnce(`${attempt}.retry.json`, "{}");
      return result;
    },
    async write(seq) {
      if (seq < 0) return;
      await store.putOnce(key(seq), canon({ v: 1, kind: "mail_cursor", seq }));
    },
  };
}

/** The act mail's ports: the ledger's entries, the cursor, the stored requests by hash, the pager. */
export function actMailPorts(p: ActStepPorts, facts: SweepFacts, memo: ActMemo, mail: () => MailContext): ActMailPorts {
  const entries = () => readEntries(p.store, memo, facts);
  return {
    entries,
    cursor: mailCursor(p.store, async () => (await entries()).length === 0, p.now),
    async act(hash: string): Promise<ActForMail | null> {
      if (!/^[0-9a-f]{64}$/.test(hash)) return null;
      // Look up the exact key, even when the hour's request listing did not fit.
      let r: Read | undefined;
      for (const hour of requestHours(p.now())) {
        r = await p.store.read(`${hour}${hash}.json`);
        if (r.state !== "absent") break;
      }
      if (r?.state !== "present") return null;
      const parsed = parseCanonical(r.text);
      if (!parsed.ok || !isObj(parsed.value) || !isObj(parsed.value.body)) return null;
      const body_c14n = canon(parsed.value.body);
      if (actHash(body_c14n) !== hash) return null;
      const sigs = Array.isArray(parsed.value.sigs) ? parsed.value.sigs : [];
      const signers: Signer[] = [];
      for (const sig of sigs) {
        const id = isObj(sig) ? sig.credential_id : undefined;
        for (const k of facts.authority?.roster.keepers ?? []) {
          const c = k.credentials.find((x) => x.credential_id === id);
          if (c !== undefined) signers.push({ keeper: k.keeper_id, key_class: c.key_class });
        }
      }
      return { body_c14n, signers };
    },
    topic: p.pager,
    // Read when a mail is worded: the console origin is the fold's (step 2), known only once the sweep has folded.
    get mail() {
      return mail();
    },
    log: p.log,
  };
}
