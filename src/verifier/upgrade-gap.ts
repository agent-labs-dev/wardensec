// The gap between a release's adoption and its stack step, when the running verifier is not the adopted one.
//
// The decision: an unadopted verifier starts nothing. It confirms, renews and undoes what is live, and it does not put
// back a hold someone undid: that is a new write, and only the adopted code may make one. So a hold undone in the gap
// stays undone until the stack step, and standing orders judge nothing meanwhile. Each fact is paged once here, because
// the entries that would mail it are written only when the adopted verifier acts.
//
// The triggers a pause discarded page the same way: they leave no ledger entry either. A drain records its count, and
// each sweep pages the counts not yet paged.

import { randomUUID } from "node:crypto";
import type { FoldState } from "../authority/kernel/fold.js";
import { DISCARDED_WORDS, UPGRADE_GAP_WORDS } from "../defend/words.js";
import { ordersInForce } from "./authority.js";
import type { PagerTopic } from "./echo.js";
import { type NoticeStore, pageOnce } from "./notice-claim.js";
import { discardKey, discardRecord, eventSlotKey, recordField } from "./standing/firing.js";
import type { SweepFacts } from "./steps.js";
import { hours } from "./store.js";
import { type Step, SWEEP_TIMEOUT_MS } from "./sweep.js";

/** A gap this long with an order in force pages: the order queues keep an event for one hour. */
export const GAP_PAGE_MS = 45 * 60_000;

export interface GapPorts {
  readonly store: NoticeStore;
  readonly pager: PagerTopic;
  readonly now: () => number;
}

/** The newest adoption, genesis's own included, while the running verifier is not the adopted one; else null. */
function gapOf(
  facts: SweepFacts,
): { readonly state: FoldState; readonly since: number; readonly prefix: string } | null {
  const state = facts.served;
  if (state === null || facts.authority?.fault !== "kernel_not_adopted") return null;
  let last = { at: state.install?.genesis_lm ?? Infinity, hash: state.install?.genesis_hash ?? "" };
  for (const d of state.decisions) {
    if (d.kind !== "release.adopt" || d.status !== "applied" || d.effective_at === undefined) continue;
    if (last.at === Infinity || d.effective_at > last.at) last = { at: d.effective_at, hash: d.body_sha256 };
  }
  return { state, since: last.at, prefix: `defend/notices/gap/${last.hash}/` };
}

/** Pages once for each live item someone undid in the gap, named `<act12>.<item>`. */
export async function pageUndoneInGap(p: GapPorts, facts: SweepFacts, items: readonly string[]): Promise<void> {
  const gap = gapOf(facts);
  if (gap === null) return;
  for (const item of items) {
    const mail = {
      subject: `Warden ALERT ${item.slice(0, 12)}`,
      text: `ALERT\n${UPGRADE_GAP_WORDS.hold_undone}\n${item}`,
    };
    await pageOnce(p.store, p.pager, `${gap.prefix}${item}/`, mail, p.now());
  }
}

/** Pages once when the gap has kept a standing order in force from judging for 45 minutes. */
export function gapStep(p: GapPorts, facts: SweepFacts): Step {
  return async () => {
    const gap = gapOf(facts);
    const now = p.now();
    if (gap === null || now - gap.since < GAP_PAGE_MS) return "ok";
    const t = Math.floor(now / 1000) * 1000;
    if (ordersInForce(gap.state, { early: t, late: t }).length === 0) return "ok";
    const mail = { subject: "Warden ALERT upgrade not finished", text: `ALERT\n${UPGRADE_GAP_WORDS.orders_waiting}` };
    await pageOnce(p.store, p.pager, `${gap.prefix}orders/`, mail, now);
    return "ok";
  };
}

const COUNTS_PREFIX = "defend/notices/discarded/";

/** A separate index for each drain, including concurrent wakes in the same millisecond. */
export const discardBatch = (now: number): string => `${hours(COUNTS_PREFIX, now)[2]}${now}-${randomUUID()}/`;

/**
 * If a drain lost its count, count only the discards it won, never a claim or another drain's event. A slot the discard
 * itself filled is no claim.
 */
async function recoverCount(store: NoticeStore, batch: string, ids: string[]): Promise<number> {
  let count = 0;
  for (const id of ids) {
    const slot = eventSlotKey(id);
    const record = await store.read(discardKey(slot));
    const taken = await store.read(slot);
    const ours = taken.state === "absent" || (taken.state === "present" && taken.text === discardRecord());
    if (record.state === "present" && recordField(record.text, "batch") === batch && ours) count++;
  }
  return count;
}

/** Pages each count recorded in this hour or the two before it once; one whose publish failed is tried again. */
export function pageDiscards(p: GapPorts): Step {
  return async () => {
    const now = p.now();
    const { keys } = await p.store.scan(hours(COUNTS_PREFIX, now));
    const counts = new Map<string, number>();
    const pending = new Map<string, string[]>();
    const sent = new Set(keys);
    for (const key of keys) {
      const saved = /^(.*\/)([0-9]+)-([0-9]+)\.json$/.exec(key);
      if (saved) counts.set(`${key.slice(0, -5)}/`, Number(saved[3]));
      const entry = /^(.*\/([0-9]+)-[a-f0-9-]{36}\/)([a-f0-9-]{36}|[0-9]+)\.json$/.exec(key);
      if (!entry) continue;
      const batch = String(entry[1]);
      const id = String(entry[3]);
      const prefix = `${batch}page/`;
      if (!id.includes("-")) counts.set(prefix, Number(id));
      else if (!sent.has(`${prefix}sent.json`) && now - Number(entry[2]) > SWEEP_TIMEOUT_MS) {
        if (!pending.has(batch)) pending.set(batch, []);
        pending.get(batch)?.push(id);
      }
    }
    for (const [batch, ids] of pending) {
      const prefix = `${batch}page/`;
      if (!counts.has(prefix)) counts.set(prefix, await recoverCount(p.store, batch, ids));
    }
    for (const [prefix, count] of counts) {
      if (!count || sent.has(`${prefix}sent.json`)) continue;
      const mail = {
        subject: "Warden ALERT DEFEND_PAUSED",
        text: `ALERT\n${DISCARDED_WORDS(count)}\nDEFEND_PAUSED`,
      };
      await pageOnce(p.store, p.pager, prefix, mail, now);
    }
    return "ok";
  };
}
