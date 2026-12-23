// A signed plan at rest: its one terminal notice and its contain timeline, written once each, by the verifier, from
// what AWS and its own ledger recorded.
//
// - **When.** The executor's `terminal` port calls this the moment a tranche's `plan_done` leaves every step final
//   (execute.ts `planTerminal`); and step 4 asks it of every plan the sweep holds, so a plan that came to rest by
//   expiring (a held tranche never confirmed) is written too. Before rest, `terminalNotice` answers null and nothing
//   is written.
// - **The notice** (terminal.ts `deliverTerminal`): write-once, published at once on the pager topic, marked sent.
// - **The timeline** (timeline.ts `containTimeline`), write-once at `defend/timeline/<plan12>.json`, which the console's
//   case strip, its 30-day p50 and p95 and the Health latency block read (src/defend/contain-read.ts). Its marks are
//   AWS's own times: the S3 LastModified of the case the scanner handed over (T3), of the verifier's plan (T4), of the
//   signed plan (T6) and of each ledger entry (step outcomes, follow writes); CloudTrail's eventTime of the calls the
//   plan cites, from the verifier's own index (T0). A mark this path has no record of (the lane's T1 and T2,
//   notice T5, the confirmation T9 that comes after rest) is absent, never estimated. Every case reaches Defend from the
//   scanner's run (`proposals/cases/`), so `detected_by` is `sweep`.

import { type PagerTopic, publishMail } from "../echo.js";
import { followFirings } from "../follow/step.js";
import { HEARTBEAT_REL } from "../heartbeat.js";
import { type IntakeStore, readIndex } from "../intake/event-index.js";
import type { DefendEntry } from "../ledger.js";
import { type DefendStore, ledgerKey } from "../store.js";
import { throttleWaits } from "./execute.js";
import type { ResponsePlan } from "./records.js";
import { deliverTerminal, type TerminalNotice, terminalNotice } from "./terminal.js";
import { containTimeline, timelineKey } from "./timeline.js";

export interface AtRestPorts {
  readonly store: DefendStore;
  /** The state bucket as the intake reads it (absolute keys): the verifier's own event index. */
  readonly intake: IntakeStore;
  readonly pager: PagerTopic;
  readonly now: () => number;
}

/** Where the console files the keeper's signature on a plan: the hour of the plan's `created`, then its hash. */
export function signedPlanKey(plan: ResponsePlan, plan_hash: string): string {
  const iso = plan.created;
  const hour = `${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}`;
  return `console/defend/signed-plans/${hour}/${plan_hash}.json`;
}

const INDEX_LOOKBACK_MS = 6 * 3_600_000;

async function lastModified(store: DefendStore, rel: string): Promise<number | null> {
  const r = await store.read(rel).catch(() => null);
  return r?.state === "present" && r.lm !== undefined ? r.lm : null;
}

/** The eventTime of each call the plan's steps cite, as the verifier's own index holds it; none when it is unread. */
async function citedCalls(intake: IntakeStore, plan: ResponsePlan, now: number): Promise<string[]> {
  const from = Date.parse(plan.created) - INDEX_LOOKBACK_MS;
  const r = await readIndex(intake, from, now).catch(() => null);
  if (r === null || !r.complete) return [];
  const out: string[] = [];
  for (const s of plan.steps) {
    for (const e of s.because.events) {
      const hit = r.entries.get(`${e.account}:${e.event_id}`);
      if (hit !== undefined) out.push(hit.event_time);
    }
  }
  return out;
}

/**
 * The heartbeat's age at an instant, in seconds, from its newest version written by then (S3's own LastModified). Null
 * when none is known, which the notice reads as Defend not having checked in.
 */
async function checkInAgeAt(store: DefendStore, at: number): Promise<number | null> {
  const writes = await store.newestWrites(HEARTBEAT_REL).catch(() => [] as const);
  const by = writes.filter((w) => w <= at);
  return by.length === 0 ? null : Math.floor((at - Math.max(...by)) / 1000);
}

/** The notice and the timeline of a plan at rest, each written once. Never throws; false while it is not at rest. */
export async function planAtRest(
  p: AtRestPorts,
  plan: ResponsePlan,
  plan_hash: string,
  entries: readonly DefendEntry[],
): Promise<boolean> {
  if (plan.drill) return false;
  const now = p.now();
  // Why a signed plan was never started: Defend's own check-in at the plan's expiry, read only for such a plan.
  const expires = Date.parse(plan.expires_at);
  const unstarted = now >= expires && !entries.some((e) => e.kind === "plan_accepted" && e.act_hash === plan_hash);
  const heartbeat_age_s = unstarted ? await checkInAgeAt(p.store, expires) : null;
  const notice = terminalNotice({ plan, plan_hash, entries, signed: true, now, heartbeat_age_s });
  if (notice === null) return false;
  try {
    await deliverTerminal(
      {
        putOnce: async (rel, body) => (await p.store.putOnce(rel, body.toString("utf8"))) === "written",
        get: async (rel) => {
          const r = await p.store.read(rel);
          return r.state === "present" ? Buffer.from(r.text, "utf8") : null;
        },
        publish: async (n: TerminalNotice) => {
          if ((await publishMail(p.pager, { subject: n.subject, text: n.lines.join("\n") })) !== "ok") {
            throw new RangeError("not published");
          }
        },
      },
      notice,
    );
    const key = timelineKey(plan_hash);
    if ((await p.store.read(key)).state !== "absent") return true;
    const seqs = new Set<number>();
    for (const e of entries) {
      if (e.act_hash !== plan_hash) continue;
      if (e.kind === "plan_step_outcome" || e.kind === "follow_fired" || e.kind === "read_back_ok") seqs.add(e.seq);
    }
    const written = new Map<number, number | null>();
    for (const seq of seqs) written.set(seq, await lastModified(p.store, ledgerKey(seq)));
    const timeline = containTimeline(plan, plan_hash, entries, {
      detected_by: "sweep",
      cited_calls: await citedCalls(p.intake, plan, now),
      call_to_plan: null,
      written: {
        events: null,
        case: await lastModified(p.store, `proposals/cases/${plan.case_sha256}.json`),
        plan: await lastModified(p.store, `defend/plans/${plan.plan_id}.json`),
        notice: null,
        signature: await lastModified(p.store, signedPlanKey(plan, plan_hash)),
        confirmation: null,
      },
      entryWritten: (seq) => written.get(seq) ?? null,
      throttle_ms: throttleWaits(entries, plan_hash),
      follow_firings: followFirings(entries, plan_hash),
    });
    // Figures are seconds with a fraction, which canonical JSON does not hold: the record is plain JSON, read by shape.
    await p.store.putOnce(key, JSON.stringify(timeline));
    return true;
  } catch {
    // The plan's outcome stands either way; a later sweep asks again (both writes are write-once).
    return false;
  }
}
