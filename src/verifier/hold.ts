// Solo holds in the verifier.
//
// With one keeper, an act that would need a second keeper waits a hold after the keeper's own confirmation: critical 15
// minutes (or the signed `assurance.critical_hold`), an early revert 30, an act on a target no open incident suggests
// 15, a standard act past its keeper's daily cap 15; a critical renewal none. Check 8 (judge/quorum.ts) decides that an
// act is `held` and until when. This module is what happens around that verdict:
//
// 1. **The notice.** The first sweep that judges an act `held` publishes HOLD to the pager topic (every channel): the
//    act sentence, the target, the key class, "takes effect at ‹time›" and what an early undo takes (echo.ts). Only after the
//    publish succeeds does it write the held record `defend/holds/<act_hash>.json` once (`If-None-Match: *`), with
//    `hold_until = max(LastModified(last counted signature) + hold, notice_at + hold)`: a notice that went out late
//    restarts the hold from the notice, so the keeper always has the whole hold to cancel. A hold whose notice was never
//    sent never runs (`holdGate` waits without a record); the act then runs out at its `not_after` (item 1: "a record whose notice was never sent never matures"). The record also carries the counters the
//    act's signatures counted, for the counter rule on the next judgement.
// 2. **The cancel.** A Defend `cancel` is a `WDD1` body of kind `defend.cancel` naming the act, signed by any key of
//    any confirmed keeper: any class, a frozen key too, any licence state, no lock (it only takes power away). The
//    console files it at `console/defend/cancels/<act_hash>/<cancel_hash>.json` as `{body, sig}`. Its counter is not
//    judged and moves no mark: a cloned key, or a second tab, can only stop an act, and restraint wins ties. A cancel
//    of an act that is not waiting (unknown, decided) is refused `unknown_act`; one that verifies makes check 8 refuse
//    the act `cancelled`, whenever it is listed.
// 3. **The gate.** A held act runs only on the first sweep at or after `hold_until + 60 s` (HOLD_SETTLE_S), which has
//    listed the act's cancel prefix after that instant and found no cancel that verifies. Past its `not_after` it runs
//    only within one sweep window of the hold's end (quorum.ts `heldRanOut`, the same bound check 8 holds); later it is
//    `expired`. The gate runs after check 8 passed, never instead of it.
// 4. **The per-keeper cap.** Each keeper's standard acts are counted in fixed slots per UTC day of the request's
//    LastModified (kernel caps.ts `slotKeys("defend_act", …)`, 12 by default). A keeper whose slots are spent signs
//    past the cap: a second keeper's confirmation, or with one keeper their own and the 15-minute hold, until the
//    estate's manual daily cap (store/slots.ts). An act judged within the cap claims a slot when it is accepted; a
//    lost claim (another sweep took the last slot) is judged again as past the cap, so two tabs never both take it.
// 5. **The count.** `holdsPending` counts held records not yet decided: the tick's `holds_pending`, drawn by the
//    template's dashboard filter `wardensec-defend-holds-pending` (metric `defend_holds_pending`).
//
// A held act is cancelled with a keeper's passkey, or undone after it runs with warden defend undo --print.
//
// 6. **Plans**. A response plan's held tranche is held like one critical act over the plan
//    hash: `announcePlanHold` publishes HOLD with the held steps in the preview's own words and writes the same held
//    record under the plan hash; `holdGate` and `judgeCancel` then apply unchanged. A cancel stops the held tranche;
//    the now tranche, already run on one signature, stands.
//
// Attacker-controlled input never throws here, never becomes a key, and never reaches a line.

import type { PolicyReader } from "../authority/kernel/assurance.js";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { claimSlot, effectiveCaps, type SlotClaim, type SlotStore, slotKeys } from "../authority/kernel/caps.js";
import { type AwsInstant, formatUtcSeconds, type Now, parseUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { planHoldMail } from "../defend/plan-words.js";
import { act12 } from "./challenge.js";
import { type MailContext, type PagerTopic, pagerMail, publishMail, type Signer } from "./echo.js";
import { type CountedSig, heldRanOut, MAX_HOLD_S, type Roster, verifyDefendSig } from "./judge/quorum.js";
import { claimNotice, type NoticeStore } from "./notice-claim.js";
import { readCancel } from "./parse.js";
import type { PlanBody } from "./plan/records.js";
import { readSignature } from "./signed-request.js";
import { CONSOLE_DEFEND_PREFIX, DEFEND_PREFIX } from "./store.js";

export const HOLDS_PREFIX = `${DEFEND_PREFIX}holds/`;
export const CANCELS_PREFIX = `${CONSOLE_DEFEND_PREFIX}cancels/`;
/** A held act runs on the first sweep at least this long after its hold ends, so a cancel filed at the end is listed. */
export const HOLD_SETTLE_S = 60;
/** A cancel body lives at most an hour: the longest act body's life (a hold is at most 45 minutes). */
export const CANCEL_MAX_SPAN_S = 60 * 60;
/** How far before `created` a cancel may be stored (the act check's clock allowance). */
const FUTURE_S = 300;

const HEX64 = /^[0-9a-f]{64}$/;
const CREDENTIAL = /^[A-Za-z0-9_-]{16,1366}$/;

/** Where the verifier writes an act's held record. */
export function holdKey(actHash: string): string {
  if (!HEX64.test(actHash)) throw new RangeError("not an action hash");
  return `${HOLDS_PREFIX}${actHash}.json`;
}

/** The directory the sweep lists for an act's cancels. */
export function cancelDir(actHash: string): string {
  if (!HEX64.test(actHash)) throw new RangeError("not an action hash");
  return `${CANCELS_PREFIX}${actHash}/`;
}

/** Where the console files a cancel: the act's hash and the cancel body's tagged hash, both checked. */
export function cancelKey(actHash: string, cancel: string): string {
  if (!HEX64.test(cancel)) throw new RangeError("not a cancel hash");
  return `${cancelDir(actHash)}${cancel}.json`;
}

// ---- the held record

export interface HeldRecord {
  readonly v: 1;
  readonly kind: "held";
  readonly act_hash: string;
  readonly act12: string;
  /** UTC seconds: the hold ends here (rounded up to the second). */
  readonly hold_until: string;
  /** UTC seconds: when the HOLD notice was published (the late clock reading, rounded up). */
  readonly notice_at: string;
  readonly hold_s: number;
  /** The counters this act's signatures counted, by credential, sorted: the next judgement's `counted`. */
  readonly counted: readonly { readonly credential_id: string; readonly counter: number }[];
}

const ceilSecond = (ms: number): number => Math.ceil(ms / 1000) * 1000;

/** The record's canonical text. */
export function heldRecordText(r: HeldRecord): string {
  return canon(r as unknown as Json);
}

type Obj = { readonly [k: string]: Json };
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const sameKeys = (o: Obj, keys: readonly string[]): boolean => {
  const k = Object.keys(o).sort();
  const want = [...keys].sort();
  return k.length === want.length && k.every((x, i) => x === want[i]);
};

/** Reads a stored held record strictly; null for anything else. */
export function readHeldRecord(stored: string): HeldRecord | null {
  if (typeof stored !== "string" || stored.length > 16 * 1024) return null;
  const p = parseCanonical(stored);
  if (!p.ok || !isObj(p.value)) return null;
  const o = p.value;
  const keys = ["v", "kind", "act_hash", "act12", "hold_until", "notice_at", "hold_s", "counted"];
  if (!sameKeys(o, keys) || o.v !== 1 || o.kind !== "held") return null;
  if (typeof o.act_hash !== "string" || !HEX64.test(o.act_hash) || o.act12 !== o.act_hash.slice(0, 12)) return null;
  if (parseUtcSeconds(String(o.hold_until)) === null || parseUtcSeconds(String(o.notice_at)) === null) return null;
  if (typeof o.hold_s !== "number" || !Number.isSafeInteger(o.hold_s) || o.hold_s < 0 || o.hold_s > MAX_HOLD_S) {
    return null;
  }
  if (!Array.isArray(o.counted) || o.counted.length > 4) return null;
  for (const c of o.counted) {
    if (!isObj(c) || !sameKeys(c, ["credential_id", "counter"])) return null;
    if (typeof c.credential_id !== "string" || !CREDENTIAL.test(c.credential_id)) return null;
    if (typeof c.counter !== "number" || !Number.isSafeInteger(c.counter) || c.counter < 0) return null;
  }
  return o as unknown as HeldRecord;
}

/** The counters a held record carries, as check 7's `counted`. */
export function countedOf(r: HeldRecord): ReadonlyMap<string, number> {
  return new Map(r.counted.map((c) => [c.credential_id, c.counter]));
}

export interface HoldAnnouncement {
  /** The act body's canonical text, as the verifier holds it. */
  readonly body_c14n: string;
  readonly act_hash: string;
  readonly signers: readonly CountedSig[];
  /** Check 8's `held` verdict. */
  readonly until_ms: number;
  readonly hold_s: number;
  readonly now: Now;
}

export interface HoldPorts {
  readonly store: NoticeStore;
  readonly now?: () => number;
  readonly topic: PagerTopic;
  readonly mail: MailContext;
}

export type Announced =
  | { readonly state: "announced"; readonly record: HeldRecord }
  /** Another sweep wrote the record first: read it. */
  | { readonly state: "exists" }
  /** Nothing was written: the hold has not started, and the next sweep tries again. */
  | { readonly state: "notice_failed" | "store_failed" };

/** The record a HOLD notice published at `now.late` would write. */
export function heldRecord(a: Omit<HoldAnnouncement, "body_c14n">): HeldRecord {
  if (!Number.isSafeInteger(a.hold_s) || a.hold_s < 0 || a.hold_s > MAX_HOLD_S) throw new RangeError("not a hold");
  const notice = ceilSecond(a.now.late);
  const until = ceilSecond(Math.max(a.until_ms, notice + a.hold_s * 1000));
  const counted = [...a.signers]
    .map((s) => ({ credential_id: s.credential_id, counter: s.counter }))
    .sort((x, y) => (x.credential_id < y.credential_id ? -1 : x.credential_id > y.credential_id ? 1 : 0));
  return Object.freeze({
    v: 1,
    kind: "held",
    act_hash: a.act_hash,
    act12: act12(a.act_hash),
    hold_until: formatUtcSeconds(until),
    notice_at: formatUtcSeconds(notice),
    hold_s: a.hold_s,
    counted: Object.freeze(counted),
  });
}

/**
 * Publishes HOLD, then writes the held record once. Called by the sweep for an act check 8 judged `held` that has no
 * record yet. Never throws for a failed publish or put: nothing is written, and the hold has not started.
 */
export function announceHold(ports: HoldPorts, a: HoldAnnouncement): Promise<Announced> {
  const signers: Signer[] = a.signers.map((s) => ({ keeper: s.keeper_id, key_class: s.key_class }));
  return announce(ports, a, (hold_until) =>
    pagerMail({ kind: "hold", body_c14n: a.body_c14n, signers, hold_until }, ports.mail),
  );
}

async function announce(
  ports: HoldPorts,
  a: Omit<HoldAnnouncement, "body_c14n">,
  mail: (until: string) => { subject: string; text: string },
): Promise<Announced> {
  const now = () => ports.now?.() ?? a.now.late;
  const recordAt = () => heldRecord({ ...a, now: { early: a.now.early, late: Math.max(now(), a.now.late) } });
  const key = holdKey(a.act_hash);
  try {
    const attempt = await claimNotice(ports.store, `defend/notices/hold/${a.act_hash}/`, now());
    if (!attempt || (await ports.store.read(key)).state !== "absent") return { state: "exists" };
    if ((await publishMail(ports.topic, mail(recordAt().hold_until))) !== "ok") {
      await ports.store.putOnce(`${attempt}.retry.json`, "{}");
      return { state: "notice_failed" };
    }
    const record = recordAt();
    const put = await ports.store.putOnce(key, heldRecordText(record));
    return put === "written" ? { state: "announced", record } : { state: "exists" };
  } catch {
    return { state: "store_failed" };
  }
}

export type HoldGate = "execute" | "wait" | "cancelled" | "expired";

export interface HoldGateInput {
  readonly act_hash: string;
  /** The act's held record as read this sweep, or null when none was written. */
  readonly record: HeldRecord | null;
  readonly not_after_ms: number;
  readonly now: Now;
  /** A cancel listed this sweep under `cancelDir(act_hash)` verified (`judgeCancel`). */
  readonly cancelled: boolean;
}

/** Whether a held act that passed check 8 may run in this sweep. */
export function holdGate(g: HoldGateInput): HoldGate {
  if (g.cancelled) return "cancelled";
  if (g.record === null || g.record.act_hash !== g.act_hash) return "wait";
  const until = parseUtcSeconds(g.record.hold_until);
  if (until === null) return "wait";
  if (heldRanOut(until, g.not_after_ms, g.now)) return "expired";
  return g.now.early < until + HOLD_SETTLE_S * 1000 ? "wait" : "execute";
}

/** Held records not yet decided: the tick's `holds_pending` (metric `defend_holds_pending`). */
export function holdsPending(records: readonly HeldRecord[], decided: (actHash: string) => boolean): number {
  return new Set(records.filter((r) => !decided(r.act_hash)).map((r) => r.act_hash)).size;
}

// ---- the Defend cancel

export const CANCEL_REFUSALS = Object.freeze([
  "schema",
  "unknown_act",
  "future",
  "expired",
  "stale",
  "not_keeper",
  "signature",
  "key_class_changed",
] as const);
export type CancelRefusal = (typeof CANCEL_REFUSALS)[number];

export interface CancelContext {
  /** The cancel object's bytes, as stored. */
  readonly stored: string;
  /** Its S3 LastModified. */
  readonly last_modified_ms: number;
  readonly env: { readonly instance_id: string; readonly hub_account_id: string };
  readonly roster: Roster;
  /** Whether an act with this hash waits (pending its quorum or held), not decided. */
  readonly waiting: (actHash: string) => boolean;
}

export type CancelVerdict =
  | {
      readonly outcome: "accepted";
      readonly act_hash: string;
      readonly keeper_id: string;
      readonly credential_id: string;
      readonly at_ms: number;
    }
  | { readonly outcome: "refused"; readonly why: CancelRefusal };

const refusedCancel = (why: CancelRefusal): CancelVerdict => Object.freeze({ outcome: "refused", why });

function readStoredCancel(stored: string): { body: Obj; sig: Obj } | null {
  if (typeof stored !== "string" || stored.length > 16 * 1024) return null;
  const p = parseCanonical(stored);
  if (!p.ok || !isObj(p.value) || !sameKeys(p.value, ["body", "sig"])) return null;
  try {
    const body = readCancel(p.value.body, "cancel.body") as Obj;
    const sig = readSignature(p.value.sig, "cancel.sig") as Obj;
    return { body, sig };
  } catch {
    return null;
  }
}

/** Judges one stored Defend cancel. Never throws for attacker-controlled input. */
export function judgeCancel(c: CancelContext): CancelVerdict {
  const parsed = readStoredCancel(c.stored);
  if (parsed === null) return refusedCancel("schema");
  const { body, sig } = parsed;
  if (body.instance_id !== c.env.instance_id || body.hub_account_id !== c.env.hub_account_id) {
    return refusedCancel("schema");
  }
  const created = parseUtcSeconds(String(body.created));
  const notAfter = parseUtcSeconds(String(body.not_after));
  if (created === null || notAfter === null) return refusedCancel("schema");
  if (c.last_modified_ms < created - FUTURE_S * 1000) return refusedCancel("future");
  if (c.last_modified_ms > notAfter) return refusedCancel("expired");
  if ((notAfter - created) / 1000 > CANCEL_MAX_SPAN_S) return refusedCancel("stale");
  const hash = body.act_hash as string;
  if (!c.waiting(hash)) return refusedCancel("unknown_act");

  // Any key of any confirmed keeper: no class floor, a frozen key too. Revoked and distrusted keys sign nothing.
  const placed = c.roster.keepers.flatMap((k) =>
    k.credentials.filter((x) => x.credential_id === sig.credential_id).map((cred) => ({ keeper: k, cred })),
  );
  if (placed.length !== 1) return refusedCancel("not_keeper");
  const { keeper, cred } = placed[0] as (typeof placed)[number];
  if (keeper.state !== "confirmed") return refusedCancel("not_keeper");
  if (cred.state === "revoked" || cred.state === "distrusted") return refusedCancel("not_keeper");
  // The counter is not judged: a drafting time past every mark turns a non-advancing counter into
  // `counter_regression`, which a cancel accepts (restraint wins ties), and no mark is returned to persist.
  const v = verifyDefendSig(
    { tag: "WDD1", body_c14n: canon(body), created_ms: Number.MAX_SAFE_INTEGER, last_modified_ms: c.last_modified_ms },
    sig,
    cred,
    c.roster,
  );
  if (!v.ok && v.why !== "counter_regression") return refusedCancel(v.why);
  return Object.freeze({
    outcome: "accepted",
    act_hash: hash,
    keeper_id: keeper.keeper_id,
    credential_id: cred.credential_id,
    at_ms: c.last_modified_ms,
  });
}

/** Whether any of this sweep's cancel verdicts stops the act: check 8's `cancelled` and the gate's. */
export function cancels(verdicts: readonly CancelVerdict[], actHash: string): boolean {
  return verdicts.some((v) => v.outcome === "accepted" && v.act_hash === actHash);
}

// ---- the per-keeper cap on standard acts

/** The keeper's daily standard-act cap: the signed `assurance.unlocked_caps.defend_act` inside its bounds, else 12. */
export function keeperActCap(read: PolicyReader): number {
  return effectiveCaps(read("assurance.unlocked_caps") ?? null).defend_act;
}

/** The keeper's fixed standard-act slots for the UTC day of `at` (the request's LastModified). */
export function keeperActSlotKeys(keeper: string, at: AwsInstant, read: PolicyReader): readonly string[] {
  return slotKeys("defend_act", keeper, at, keeperActCap(read));
}

/** Whether every one of the keeper's slots for that day is in the sweep's listing: check 8's `past_cap`. */
export function keeperCapSpent(seen: ReadonlySet<string>, keeper: string, at: AwsInstant, read: PolicyReader): boolean {
  return keeperActSlotKeys(keeper, at, read).every((k) => seen.has(k));
}

/**
 * Claims one of the keeper's slots for an act accepted within the cap. `cap_hit`: another sweep took the last one, so
 * the act is judged again past the cap; `store_failed`: nothing counted, the act is not accepted this sweep.
 */
export function claimKeeperAct(
  store: SlotStore,
  keeper: string,
  at: AwsInstant,
  read: PolicyReader,
  seen: ReadonlySet<string> = new Set(),
): Promise<SlotClaim> {
  return claimSlot(
    store,
    keeperActSlotKeys(keeper, at, read).filter((k) => !seen.has(k)),
  );
}

// ---- a response plan's held tranche

export interface PlanHoldAnnouncement {
  readonly plan: PlanBody;
  readonly plan_hash: string;
  readonly signers: readonly CountedSig[];
  /** The plan judge's held state: `until_ms` and `hold_s`. */
  readonly until_ms: number;
  readonly hold_s: number;
  readonly now: Now;
}

/**
 * Publishes the plan's HOLD notice, then writes its held record once under the plan hash, as `announceHold` does for
 * an act. Never throws for a failed publish or put: nothing is written, and the hold has not started.
 */
export function announcePlanHold(ports: HoldPorts, a: PlanHoldAnnouncement): Promise<Announced> {
  return announce(ports, { ...a, act_hash: a.plan_hash }, (until) =>
    planHoldMail(a.plan, a.plan_hash, until, a.signers, ports.mail.genesis_hash),
  );
}
