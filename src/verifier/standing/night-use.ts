// Night watch's live use check ("Targets"): each target must be unused at the firing, read from the lane's events since
// it was made (src/lane/use-index.ts), never from the hourly inventory.
//
// The lane's word is never taken alone. A lane record counts only when its bytes are authentic again (authentic.ts) and
// their SHA-256 is the verifier's own index's for that account:id. And the read must be complete: every event the index
// holds from the creation on must be among those proved lane records, or nothing is known and every target is
// `use_unknown`, which holds (proof or silence). So a lane that drops, hides or rewrites the record of a use makes
// night watch hold, never freeze.
//
// The lane and the index carry only the event names the intake forwards, so a use through any other API (an ECR
// pull, an S3 read, sts:GetCallerIdentity) is invisible to them. For keys and roles the verifier therefore also asks
// IAM itself at the firing (`IamLastUse`): iam:GetAccessKeyLastUsed for a key, iam:GetRole's RoleLastUsed for a role,
// through the member's Defend act role in observe mode (its ReadTarget statement grants both on the target), an
// observe call the verifier's hands make (actions/table.ts lists iam:GetAccessKeyLastUsed among the key's observe reads). A target minted minutes ago that
// IAM reports any last use for has been used, so it holds; one IAM cannot be asked about holds too (`use_unknown`).
// IAM counts its creator's own assume of a new role as a use, so such a role holds: the safe direction. A user or a
// login profile has no such single read and is decided by the lane alone.
//
// What it cannot see: a use AWS has not yet delivered to the hub at the firing (CloudTrail's own delay), nor one IAM
// has not yet recorded. Night watch's 15-minute bound on offspring is what keeps that window short.

import { UseIndex, type UseQuery } from "../../lane/use-index.js";
import { authenticEvent, type IntakeScope } from "../intake/authentic.js";
import {
  type IndexEntry,
  type IntakeStore,
  LANE_SKEW_MS,
  type LaneReader,
  readIndex,
  readLaneEnvelopes,
  refOf,
} from "../intake/event-index.js";
import type { Target } from "./derive.js";

/** IAM's own word on a target's last use: when (ms), `never`, or null when it could not be read. */
export type LastUse = number | "never" | null;

/** The live IAM reads: one per key or role target, at the firing. */
export interface IamLastUse {
  accessKey(target: Extract<Target, { kind: "access_key" }>): Promise<LastUse>;
  role(target: Extract<Target, { kind: "role" }>): Promise<LastUse>;
}

const lastUseKey = (t: Target): string | null =>
  t.kind === "access_key" ? `key:${t.account}:${t.key_id}` : t.kind === "role" ? `role:${t.arn}` : null;

/** Ask IAM about every key and role target; a read that throws is null (unknown), never `never`. */
export async function readIamLastUse(iam: IamLastUse, targets: readonly Target[]): Promise<Map<string, LastUse>> {
  const out = new Map<string, LastUse>();
  for (const t of targets) {
    const k = lastUseKey(t);
    if (k === null || out.has(k)) continue;
    let v: LastUse;
    try {
      v = t.kind === "access_key" ? await iam.accessKey(t) : t.kind === "role" ? await iam.role(t) : null;
    } catch {
      v = null;
    }
    out.set(k, v === "never" || (typeof v === "number" && Number.isFinite(v)) ? v : null);
  }
  return out;
}

/**
 * The lane's answer, corrected by IAM's for keys and roles: used when either says used, unknown when either cannot
 * say, unused only when both say unused. A key or role IAM was not asked about is unknown.
 */
export function withIamLastUse(live: LiveUse, last: ReadonlyMap<string, LastUse>): LiveUse {
  return {
    complete: live.complete,
    used: (target, since) => {
      const lane = live.used(target, since);
      const k = lastUseKey(target);
      if (k === null || lane === true) return lane;
      const v = last.get(k);
      if (v === undefined || v === null) return null;
      // The target was made at `since`, minutes ago: any last use IAM records for it is a use since it was made.
      if (v !== "never") return true;
      return lane;
    },
  };
}

/** Required evidence by creation time, retained only during the bounded retries of one queue delivery. */
export type LiveUseSnapshots = Map<number, ReadonlyMap<string, IndexEntry>>;

export interface LiveUse {
  /** Whether every required index entry since the read's start is among the proved lane records. */
  readonly complete: boolean;
  /** For NightWatchContext.used: true used, false unused, null when the read cannot say. */
  readonly used: (target: Target, since_ms: number) => boolean | null;
}

export function queryOf(t: Target): UseQuery {
  switch (t.kind) {
    case "access_key":
      return { kind: "access_key", key_id: t.key_id };
    case "user":
      return { kind: "user", arn: t.arn };
    case "role":
      return { kind: "role", arn: t.arn };
    case "login_profile":
      return { kind: "login_profile", account: t.account, user_name: t.user_name };
  }
}

/**
 * The pure check: the lane's envelopes, proved against the index entries, for targets made at or after `fromMs`.
 * `creator` is the creating principal's ARN (src/rules/clauses/creator.ts `creatorOf`), whose own assumes of a new role are not a use.
 */
export function liveUseOf(
  envelopes: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
  fromMs: number,
  creator: string | null,
  required: ReadonlyMap<string, IndexEntry> = index,
): LiveUse {
  const uses = new UseIndex();
  const proved = new Set<string>();
  for (const body of envelopes) {
    const a = authenticEvent(body, scope);
    if (!a.ok) continue;
    const ref = refOf(a.event);
    if (proved.has(ref)) continue;
    const e = index.get(ref);
    if (e === undefined || e.sha256 !== a.event.sha256) continue;
    proved.add(ref);
    uses.add(a.event.detail);
  }
  let complete = true;
  for (const [ref, e] of required) {
    const t = Date.parse(e.event_time);
    if (Number.isNaN(t) || t < fromMs) continue;
    if (!proved.has(ref) || index.get(ref)?.sha256 !== e.sha256) {
      complete = false;
      break;
    }
  }
  return {
    complete,
    used: (target, since) => (!complete || since < fromMs ? null : uses.used(queryOf(target), since, creator)),
  };
}

/**
 * The live check for one firing: the index and the lane from `fromMs` (the oldest offspring's creation) to now, and
 * IAM's own last-use read for each key and role among `targets`.
 */
export async function readLiveUse(
  ports: {
    readonly store: IntakeStore;
    readonly lane: LaneReader;
    readonly scope: IntakeScope;
    readonly iam: IamLastUse;
  },
  fromMs: number,
  nowMs: number,
  creator: string | null,
  targets: readonly Target[],
  snapshots?: LiveUseSnapshots,
): Promise<LiveUse> {
  const unknown: LiveUse = { complete: false, used: () => null };
  if (!Number.isSafeInteger(fromMs) || !Number.isSafeInteger(nowMs) || nowMs < fromMs) return unknown;
  const index = await readIndex(ports.store, fromMs, nowMs);
  if (!index.complete) return unknown;
  // A busy account can always have another event in transit. Keep the original proof obligation fixed,
  // while still checking later witnessed uses and asking IAM again on every attempt.
  const required = snapshots?.get(fromMs) ?? index.entries;
  snapshots?.set(fromMs, required);
  const lane = await readLaneEnvelopes(ports.lane, fromMs - LANE_SKEW_MS, nowMs + LANE_SKEW_MS);
  if (!lane.complete) return unknown;
  const live = liveUseOf(lane.bodies, index.entries, ports.scope, fromMs, creator, required);
  return withIamLastUse(live, await readIamLastUse(ports.iam, targets));
}
