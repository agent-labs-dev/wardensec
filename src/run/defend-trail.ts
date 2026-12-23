import { type Clock, Semaphore } from "../aws/ratelimit.js";
import type { CloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { cloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { DEFAULT_RETRY, RateLimiters } from "../collectors/aws/ratelimit.js";
import type { LookedUpEvent } from "../collectors/aws/trail-event.js";
import { collectLaneObjects, type LaneObjectReader } from "../collectors/aws/trail-stream.js";
import { ApiCallBudget, type RawPage, type ScopeContext } from "../collectors/aws/types.js";
import { type DefendKeyLookup, type DefendTrailRead, KEY_LIFETIME_MS, type OwedCall } from "../defend/audit.js";
import type { AccountId, Region, RunId } from "../model/index.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import type { ObsLog } from "../obs/log.js";
import { StateStore } from "../state/s3.js";
import type { TrailEvent } from "../verifier/trail-confirm.js";
import { awsliteCredentialsFor } from "./awslite-creds.js";
import type { EventScope } from "./composition.js";
import { laneReader } from "./lane-store.js";
import type { StepContext } from "./lifecycle.js";

// The Defend audit's trail. Read-only, under the scanner's own identity:
//   (a) the lane's objects of the run's window, the `defend` family selected by the AWS-written session issuer or the
//       worn Defend identity. Every member forwarder (wardensec-trail) carries each write but the closed noise names
//       (src/model/lane-forward.ts NOISE_NAMES), none of which a Defend role is granted; a refused attempt under one of
//       them is not carried (a dedicated issuer forwarder is an open decision). One
//       read, made into a DefendTrailRead per account and region: `read` only when the lane's read was whole and the
//       family's coverage receipt is OK, otherwise refused with the reason it stopped. This proves
//       DEFEND_UNLEDGERED_WRITE and DEFEND_IDENTITY_SPOOFED (over writes: read-only calls are never forwarded).
//   (b) LookupEvents by AccessKeyId for each ledger key the window owes a trail, under the broker's session in the
//       call's account and region, so DEFEND_UNCONFIRMED is proven even when the lane missed a record. Never Insights
//       (principle 11: it bills every byte it scans).

/** The window is the run's event window, held between these: an hour is too short to prove a call an hour old. */
export const DEFEND_TRAIL_MIN_HOURS = 3;
export const DEFEND_TRAIL_MAX_HOURS = 6;
/** At most this many lookups by key a run; past it the lane alone answers for the rest, and a gap where it cannot. */
export const DEFEND_LOOKUP_MAX_KEYS = 40;
export const DEFEND_LOOKUP_CONCURRENCY = 4;
const LOOKUP_BOUNDS = { maxPages: 5, maxItems: 250 } as const;
const HOUR_MS = 3_600_000;

export interface DefendTrailPorts {
  /** The lane's objects under the install's state prefix. */
  readonly lane: LaneObjectReader;
  /** CloudTrail in one account and region, with that account's own session; null when the broker holds none. */
  lookup(account: AccountId, region: Region): Promise<Pick<CloudTrailClient, "lookupAll"> | null>;
}

export interface DefendTrailSource {
  readonly ports: DefendTrailPorts;
  readonly window_hours: number;
  readonly clock: Clock;
  readonly log: ObsLog;
  readonly run_id: RunId;
  /** The hub and its home region, where the lane's objects live. */
  readonly hub: { readonly account: AccountId; readonly region: Region };
}

/** The run's window in whole hours: from its earliest event scope to now, held to the bounds above. */
export function defendTrailHours(now: number, eventScopes: readonly Pick<EventScope, "from">[]): number {
  const since = eventScopes.reduce((m, s) => Math.min(m, Date.parse(s.from)), now);
  const hours = Number.isFinite(since) ? Math.ceil((now - since) / HOUR_MS) : DEFEND_TRAIL_MIN_HOURS;
  return Math.min(DEFEND_TRAIL_MAX_HOURS, Math.max(DEFEND_TRAIL_MIN_HOURS, hours));
}

function laneContext(s: DefendTrailSource, deadline_ms: number): ScopeContext {
  return {
    run_id: s.run_id,
    account: s.hub.account,
    region: s.hub.region,
    clock: s.clock,
    limiters: new RateLimiters(s.clock),
    retry: DEFAULT_RETRY,
    budget: { api_calls: new ApiCallBudget(100_000), bytes_per_collector: 512 * 1024 * 1024, deadline_ms },
    log: s.log,
  };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** One lane row as the audit reads it: the record as JSON text, the key and the read-only flag beside it. */
function trailEventOf(
  e: Pick<LookedUpEvent, "EventName" | "EventSource" | "ReadOnly"> & { CloudTrailEvent: unknown },
): {
  account: string | null;
  region: string | null;
  event: TrailEvent;
} | null {
  const r = e.CloudTrailEvent;
  if (!isObj(r)) return null;
  const ui = isObj(r.userIdentity) ? r.userIdentity : {};
  return {
    account: str(r.recipientAccountId),
    region: str(r.awsRegion),
    event: {
      eventName: e.EventName,
      eventSource: e.EventSource ?? "",
      readOnly: typeof e.ReadOnly === "boolean" ? String(e.ReadOnly) : null,
      accessKeyId: str(ui.accessKeyId),
      cloudTrailEvent: JSON.stringify(r),
    },
  };
}

/**
 * (a) The `defend` family from the lane's objects of the run's window, one DefendTrailRead per account in scope and
 * each region it plans, the IAM region, and any region its Defend events name. Never throws: a read that failed is
 * refused for every one of them.
 */
export async function readDefendLane(
  s: DefendTrailSource,
  i: { readonly now: number; readonly accounts: readonly { account: AccountId; regions: readonly string[] }[] },
): Promise<DefendTrailRead[]> {
  const rows: { account: string | null; region: string | null; event: TrailEvent }[] = [];
  let read: { from: string; to: string } | { refused: string };
  try {
    const sink = (page: RawPage) => {
      const body = page.body;
      const events = isObj(body) && Array.isArray(body.Events) ? body.Events : [];
      for (const e of events) {
        if (!isObj(e) || typeof e.EventName !== "string") continue;
        const row = trailEventOf(e as never);
        if (row !== null) rows.push(row);
      }
    };
    const lane = await collectLaneObjects(laneContext(s, i.now + 10 * 60_000), { lane: s.ports.lane }, sink, {
      now: new Date(i.now).toISOString(),
      window_hours: s.window_hours,
      families: ["defend"],
    });
    const coverage = lane.families.find((f) => f.family === "defend")?.coverage;
    read =
      lane.complete && coverage?.status === "OK"
        ? lane.window
        : { refused: coverage?.reason ?? "PaginationIncomplete" };
  } catch {
    read = { refused: "ReadFailed" };
  }

  const regions = new Map<string, Set<string>>();
  for (const a of i.accounts) regions.set(a.account, new Set([...a.regions, GLOBAL_REGION]));
  for (const r of rows) if (r.account !== null && r.region !== null) regions.get(r.account)?.add(r.region);
  const out: DefendTrailRead[] = [];
  for (const [account, rs] of regions) {
    for (const region of [...rs].sort()) {
      out.push({
        account: account as AccountId,
        region,
        read:
          "refused" in read
            ? { status: "refused", reason: read.refused }
            : {
                status: "read",
                value: {
                  from: read.from,
                  to: read.to,
                  events: rows.filter((r) => r.account === account && r.region === region).map((r) => r.event),
                },
              },
      });
    }
  }
  return out;
}

/** (b) LookupEvents by AccessKeyId for each owed key, from the key's first use to now. Never throws. */
export async function lookupDefendKeys(
  s: DefendTrailSource,
  owed: readonly OwedCall[],
  now: number,
  signal?: AbortSignal,
): Promise<DefendKeyLookup[]> {
  const one = async (c: OwedCall): Promise<DefendKeyLookup | null> => {
    if (signal?.aborted === true) return null;
    const from = c.at - KEY_LIFETIME_MS;
    const refused = (reason: string): DefendKeyLookup => ({ ...c, read: { status: "refused", reason } });
    const client = await s.ports.lookup(c.account, c.region as Region).catch(() => null);
    if (client === null) return refused("no_session");
    const r = await client
      .lookupAll(
        { attribute: { key: "AccessKeyId", value: c.key }, startTime: new Date(from), endTime: new Date(now) },
        LOOKUP_BOUNDS,
      )
      .catch(() => null);
    if (r === null) return refused("ReadFailed");
    if (r.outcome === "throttled") return refused("Throttling");
    if (r.outcome === "refused") return refused(r.code);
    return {
      account: c.account,
      region: c.region,
      key: c.key,
      read: {
        status: "read",
        value: {
          from: new Date(from).toISOString(),
          to: new Date(now).toISOString(),
          events: r.events.map((e) => ({
            eventName: e.eventName,
            eventSource: e.eventSource,
            readOnly: e.readOnly,
            accessKeyId: e.accessKeyId,
            cloudTrailEvent: e.cloudTrailEvent,
          })),
        },
      },
    };
  };
  // LookupEvents is limited per account and region: one region's keys are looked up in turn, a few regions at once.
  const capped = owed.slice(0, DEFEND_LOOKUP_MAX_KEYS);
  const byScope = new Map<string, number[]>();
  capped.forEach((c, i) => {
    const k = `${c.account}/${c.region}`;
    byScope.set(k, [...(byScope.get(k) ?? []), i]);
  });
  const got: (DefendKeyLookup | null)[] = capped.map(() => null);
  const slots = new Semaphore(DEFEND_LOOKUP_CONCURRENCY);
  await Promise.all(
    [...byScope.values()].map((idx) =>
      slots.run(async () => {
        for (const i of idx) got[i] = await one(capped[i] as OwedCall);
      }),
    ),
  );
  return got.filter((r): r is DefendKeyLookup => r !== null);
}

/** The deployed ports: the hub's state bucket for the lane's objects, each account's own session for CloudTrail. */
export function awsliteDefendTrail(
  ctx: StepContext,
  hub: { account: AccountId; region: Region },
): DefendTrailPorts | null {
  const hubScope = ctx.broker.scope(hub.account, hub.region);
  if (hubScope === null) return null;
  const config = ctx.run.config.config;
  const state = new StateStore({
    s3: ctx.clients.client("s3", hubScope),
    bucket: config.state.bucket,
    instance_id: config.instance_id,
    log: ctx.log,
  });
  const credentials = awsliteCredentialsFor({
    broker: ctx.broker,
    clients: ctx.clients,
    hub_account: hub.account,
    home_region: hub.region,
  });
  return {
    lane: laneReader(state),
    lookup: async (account, region) => {
      const c = await credentials(account);
      return c === null ? null : cloudTrailClient({ region, credentials: () => c });
    },
  };
}
