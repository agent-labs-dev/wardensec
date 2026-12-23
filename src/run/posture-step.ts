// The run's write of the assurance panel's facts (wiring audit 2 D6): after the fold, once per run, one overwritable
// object under posture/assurance.json that the console, `warden assurance` and the daily letter all read
// (src/posture/store.ts).

import { stateKeys } from "../model/manifest.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import type { PostureFacts } from "../posture/assurance.js";
import { type LivePosture, licenceOf, postureFactsOf } from "../posture/facts.js";
import { encodeLivePosture, encodePosture, storedLivePosture } from "../posture/store.js";
import type { StateStore } from "../state/s3.js";
import type { AuthorityRun } from "./authority.js";
import { livePostureOf, type PostureReads } from "./posture-live.js";

export interface PostureStepInput {
  readonly store: Pick<StateStore, "putBytes" | "scope"> | null;
  /** The run's authority fold, or null when it read none. */
  readonly authority: Pick<AuthorityRun, "state" | "held"> | null;
  readonly run_id: string;
  readonly nowMs: number;
  /** What the run read of the account; absent, every live row is "not read". */
  readonly live?: LivePosture;
  /** "ecs" when the run is an ECS task: the panel then says what has no counterpart there. */
  readonly hosting?: "ecs";
  readonly log: ObsLog;
}

/** The facts this run vouches for (also what the letter's assurance line reads), or null. */
export async function persistPosture(i: PostureStepInput): Promise<PostureFacts | null> {
  if (i.authority === null) return null;
  const facts = postureFactsOf(i.authority.state, {
    ...(i.live === undefined ? {} : { live: i.live }),
    licence: licenceOf(i.authority.held.license),
    ...(i.hosting === undefined ? {} : { hosting: i.hosting }),
  });
  if (facts === null) return null;
  if (i.store === null) return facts;
  try {
    await i.store.putBytes(
      stateKeys.posture(i.store.scope),
      encodePosture({ run_id: i.run_id, at_ms: i.nowMs, facts }),
      "application/json",
    );
  } catch (e) {
    // The same event the delivery book and the notice ledger use: a write beside the round that did not land.
    i.log.warn("push.notify.undelivered", { destination: "posture", error: errorInfo(e) });
    return facts;
  }
  return facts;
}

/** the live rows this run's posture write folds in. */
export async function livePostureFor(i: {
  readonly store: Pick<StateStore, "putBytes" | "getBytes" | "scope"> | null;
  readonly full: boolean;
  readonly reads: (readSensor: boolean) => PostureReads | Promise<PostureReads>;
  readonly run_id: string;
  readonly nowMs: number;
  readonly log: ObsLog;
}): Promise<LivePosture> {
  const cached = i.full || i.store === null ? null : await storedLivePosture(i.store, i.store.scope, i.nowMs);
  const reads = await i.reads(cached?.flow_logs === undefined);
  const live = livePostureOf(reads);
  if (!i.full) {
    // Every run verifies Object Lock and resolves membership. Only a positive member-only response
    // explains a missing policy read. A failed directory lookup cannot establish that boundary.
    const { org } = reads;
    const member =
      org.mode === "member" &&
      org.management_account !== null &&
      org.management_account !== reads.hub &&
      org.errors.every(
        (e) =>
          e.api === "organizations:ListAccounts" && (e.code === "AccessDenied" || e.code === "AccessDeniedException"),
      ) &&
      org.errors.length > 0 &&
      !reads.receipts.some((r) => r.collector === "orgs" && r.account === reads.hub);
    return {
      ...live,
      ...cached,
      records_locked: live.records_locked,
      guard: cached?.guard ?? live.guard ?? (member ? { live: null, member_account: true } : null),
    };
  }
  if (i.store !== null) {
    try {
      // The cache stores observed policy values only. A member-only result has no value, and writing
      // it as a nested null makes the entire record unreadable, including the independent sensor read.
      const observed = live.guard?.live === null ? { ...live, guard: null } : live;
      await i.store.putBytes(
        stateKeys.postureLive(i.store.scope),
        encodeLivePosture({ run_id: i.run_id, at_ms: i.nowMs, live: observed }),
        "application/json",
      );
    } catch (e) {
      i.log.warn("push.notify.undelivered", { destination: "posture", error: errorInfo(e) });
    }
  }
  return live;
}
