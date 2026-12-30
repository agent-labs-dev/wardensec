// The lease on ECS, where there is no Kubernetes Lease object: the same LeaseApi (lease.ts) kept in one object of the
// state bucket, wardensec/<install id>/leases/<name>, and written only with S3's conditional writes. A create carries
// If-None-Match: "*", a replace carries If-Match on the ETag that was read, so of two writers working from the same
// read exactly one lands. The ETag is the resourceVersion. The bucket keeps every write as a locked version, so each
// renewal leaves a small record for the state retention.
//
// Two holders use it. The lane holds "lane" through LaneLease, exactly as it holds the Kubernetes Lease on EKS. The
// scanner takes "scanner" once at start (takeRunLease): a scheduled task that finds it held exits at once, which is
// what CronJob Forbid gives on EKS. The run renews it while it lasts, so a killed run blocks the next one for two
// minutes after its last renewal, and for up to four when its clock ran ahead of S3's. A run that loses its lease must
// stop: most state writes do not check it. So the run counts its lease as lost RUN_LEASE_MARGIN_MS before another run
// could take it, on a timer that waits for no reply from S3.
//
// A v0.1.0 scanner reads the same object after a rollback, and judges duration_s by its own clock. So a scanner lease
// states the duration v0.1.0 writes there, and its real one in lapse_s, which v0.1.0 passes over.

import { AwsError } from "../awslite/http.js";
import type { PutOptions, S3Client } from "../awslite/s3.js";
import { InstanceId } from "../model/primitives.js";
import { ECS_RUN_DEADLINE_MS } from "../runtime/ecs-paths.js";
import { readStoredVersion } from "../state/stored-version.js";
import { CYCLE_ID, HOLDER, type LeaseApi, type LeaseRecord, type LeaseSpec, type LeaseWrite } from "./lease.js";

export type LeaseName = "lane" | "scanner";

/** The three S3 calls the lease makes, against the state bucket, with the bucket owner checked by the client. */
export type LeaseObjectStore = Pick<S3Client, "getObject" | "putObjectIfAbsent" | "putObjectIfMatch">;

/** A lease as S3 holds it: the record, and when it was last written by the later of S3's clock and the writer's. */
export interface S3LeaseRecord extends LeaseRecord {
  readonly renewedMs: number;
  /** The renewal time as its writer wrote it, which says which of its writes this is. */
  readonly renewTime: string;
  /** S3's own time when it answered the read; null when the answer carried none. */
  readonly readMs: number | null;
}

export interface S3LeaseApi extends LeaseApi {
  get(): Promise<S3LeaseRecord | null>;
  /** `wanted` is asked again before a second write, for a holder that may have stopped wanting the lease meanwhile. */
  replace(spec: LeaseSpec, resourceVersion: string, wanted?: () => boolean): Promise<LeaseWrite>;
}

export const RUN_DEADLINE_MS = ECS_RUN_DEADLINE_MS;
/** The run lease lapses this long after its last renewal. */
export const RUN_LEASE_DURATION_S = 120;
/** The duration v0.1.0 gives its run lease, and the least it is shown: far more than its clock can be off. */
const V010_RUN_LEASE_DURATION_S = 3900;
export const RUN_LEASE_RENEW_MS = 40_000;
/**
 * How long before the lapse a run with no confirmed renewal gives the lease up for lost: the time it needs to stop its
 * work and exit, and for S3's clock, which dates a write to the whole second, to differ from the next run's. One renewal
 * can fail and the next still keep it.
 */
export const RUN_LEASE_MARGIN_MS = 20_000;
/** How far S3 lets the clock that signs a request be from its own. */
export const MAX_CLOCK_SKEW_MS = 900_000;

const MAX_BYTES = 4096;
const MAX_DURATION_S = 7200;
// Every conditional put carries its SHA-256 checksum (x-amz-checksum-sha256), which the state bucket's Object Lock
// accepts; the client has no separate Object Lock header option.
const PUT: PutOptions = { contentType: "application/json" };

export function s3LeaseKey(instanceId: string, name: LeaseName): string {
  if (!InstanceId.safeParse(instanceId).success) throw new Error("lease: not an install id");
  return `wardensec/${instanceId}/leases/${name}`;
}

interface Body {
  readonly v: 1;
  readonly name: LeaseName;
  readonly holder: string | null;
  readonly duration_s: number;
  /** When the lease lapses, if that is before duration_s: the scanner's only. */
  readonly lapse_s?: number;
  readonly transitions: number;
  readonly last_cycle: string | null;
  readonly acquire_time: string;
  readonly renew_time: string;
}

function bytesOf(name: LeaseName, spec: LeaseSpec): Uint8Array {
  const body: Body = {
    v: 1,
    name,
    holder: spec.holder,
    ...(name === "scanner"
      ? { duration_s: Math.max(spec.durationS, V010_RUN_LEASE_DURATION_S), lapse_s: spec.durationS }
      : { duration_s: spec.durationS }),
    transitions: spec.transitions,
    last_cycle: spec.lastCycle,
    acquire_time: spec.acquireTime,
    renew_time: spec.renewTime,
  };
  return new TextEncoder().encode(JSON.stringify(body));
}

// The holder's own time, held to at most one duration past S3's, so a holder with a clock far ahead cannot keep
// the lease for ever; S3's time alone when the writer's is unreadable. Without S3's time, the holder's clock counts as
// being as far behind as a signed request allows, so the lease is never taken while its holder still counts on it.
function renewedAt(renewTime: string, durationS: number, modified: Date | null): number | null {
  const own = Date.parse(renewTime);
  if (modified === null) return Number.isFinite(own) ? own + MAX_CLOCK_SKEW_MS : null;
  const s3 = modified.getTime();
  return Number.isFinite(own) ? Math.max(s3, Math.min(own, s3 + durationS * 1000)) : s3;
}

function parseBody(
  bytes: Uint8Array,
  name: LeaseName,
  { etag, lastModified, date }: { etag: string; lastModified: Date | null; date: Date | null },
): S3LeaseRecord | null {
  let b: Partial<Record<keyof Body, unknown>>;
  try {
    b = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as typeof b;
  } catch {
    return null;
  }
  if (b === null || typeof b !== "object" || b.v !== 1 || b.name !== name) return null;
  const { holder, duration_s: d, lapse_s: lapse = d, transitions: t, last_cycle: cycle, renew_time: renew } = b;
  if (holder !== null && (typeof holder !== "string" || !HOLDER.test(holder))) return null;
  if (typeof d !== "number" || !Number.isInteger(d) || d < 1 || d > MAX_DURATION_S) return null;
  if (typeof lapse !== "number" || !Number.isInteger(lapse) || lapse < 1 || lapse > d) return null;
  if (typeof t !== "number" || !Number.isInteger(t) || t < 0) return null;
  if (cycle !== null && (typeof cycle !== "string" || !CYCLE_ID.test(cycle))) return null;
  if (typeof renew !== "string") return null;
  const renewedMs = renewedAt(renew, lapse, lastModified);
  if (renewedMs === null) return null;
  const readMs = date?.getTime() ?? null;
  return {
    holder,
    durationS: lapse,
    transitions: t,
    lastCycle: cycle,
    resourceVersion: etag,
    renewedMs,
    renewTime: renew,
    readMs,
  };
}

/** The LeaseApi over one object of the state bucket. A read S3 refuses, or a body off its shape, throws. */
export function s3LeaseApi(o: {
  readonly s3: LeaseObjectStore;
  readonly bucket: string;
  readonly instanceId: string;
  readonly name: LeaseName;
}): S3LeaseApi {
  const key = s3LeaseKey(o.instanceId, o.name);
  const get = async (): Promise<S3LeaseRecord | null> => {
    const base = await readStoredVersion(
      async () => {
        try {
          const object = await o.s3.getObject(o.bucket, key, { maxBytes: MAX_BYTES });
          if (object.etag === null) throw new Error("lease read failed");
          return { ...object, etag: object.etag };
        } catch (error) {
          if (error instanceof AwsError && (error.status === 404 || error.code === "NoSuchKey")) return null;
          throw error;
        }
      },
      (object) => parseBody(object.body, o.name, object),
    );
    if (base.value === null) throw new Error("lease read failed");
    return base.value ?? null;
  };
  const landed = (spec: LeaseSpec, r: { etag: string | null; date: Date | null }): LeaseWrite =>
    r.etag === null
      ? { ok: false, reason: "failed" }
      : {
          ok: true,
          record: {
            holder: spec.holder,
            durationS: spec.durationS,
            transitions: spec.transitions,
            lastCycle: spec.lastCycle,
            resourceVersion: r.etag,
          },
        };
  return {
    get,
    async create(spec) {
      const r = await o.s3.putObjectIfAbsent(o.bucket, key, bytesOf(o.name, spec), PUT);
      return r.ok ? landed(spec, r) : { ok: false, reason: "conflict" };
    },
    async replace(spec, rv, wanted = () => true) {
      const bytes = bytesOf(o.name, spec);
      const r = await o.s3.putObjectIfMatch(o.bucket, key, bytes, rv, PUT);
      if (r.ok) return landed(spec, r);
      if (r.reason === "changed" && spec.holder !== null) {
        // A renewal whose reply was lost moved the ETag on. If the object still names this holder, the last write was
        // its own (nobody else writes that name), so it renews over what S3 holds now. Any other holder: lost.
        const cur = await get();
        if (cur !== null && cur.holder === spec.holder && wanted()) {
          const again = await o.s3.putObjectIfMatch(o.bucket, key, bytes, cur.resourceVersion, PUT);
          if (again.ok) return landed(spec, again);
        }
      }
      return { ok: false, reason: "conflict" };
    },
  };
}

export type RunLeaseTake =
  | { readonly status: "held"; readonly stillHeld: () => Promise<boolean>; readonly release: () => Promise<void> }
  | { readonly status: "busy" }
  | { readonly status: "unread" };

/** What keeps a run lease renewed while the run lasts. */
export interface RunLeaseHeartbeat {
  /** Calls `beat` every `ms`, without keeping the process alive, until the function it returns is called. */
  readonly every: (ms: number, beat: () => void) => () => void;
  /** Calls `expire` once after `ms`, without keeping the process alive, unless the function it returns is called. */
  readonly after: (ms: number, expire: () => void) => () => void;
  /** Milliseconds on a clock that is never set back or forward. */
  readonly monotonic: () => number;
  /**
   * Called at most once, when another run holds the lease or no renewal was confirmed in time, with how long is left
   * before the last confirmed renewal lapses: RUN_LEASE_MARGIN_MS, or less (even below zero) after a stall.
   */
  readonly onLost: (lapsesInMs: number) => void;
  /** Called when the lease could not be given up at the end, so the next run waits for it to lapse. */
  readonly onUnreleased: (error: unknown) => void;
}

const iso = (ms: number): string => new Date(ms).toISOString();

/**
 * The scanner's one try at its run lease at start. "busy": another run holds it and has not run out (by S3's time);
 * "unread": the lease could not be read, or written in time, so no run may start. A held lease is renewed by
 * `heartbeat`, when one is given, and is given up when the run ends. One with no renewal confirmed RUN_LEASE_MARGIN_MS
 * before it lapses is lost, and one S3 took that long to grant is never held.
 */
export async function takeRunLease(
  api: S3LeaseApi,
  identity: string,
  clock: () => number,
  durationS = RUN_LEASE_DURATION_S,
  heartbeat?: RunLeaseHeartbeat,
): Promise<RunLeaseTake> {
  if (!HOLDER.test(identity)) throw new Error("holder identity is off its grammar");
  const spec = (now: number, transitions: number, lastCycle: string | null, acquired = now): LeaseSpec => ({
    holder: identity,
    durationS,
    transitions,
    lastCycle,
    acquireTime: iso(acquired),
    renewTime: iso(now),
  });
  const monotonic = heartbeat?.monotonic ?? clock;
  const held = async (taken: LeaseRecord, acquired: number, sent: number): Promise<RunLeaseTake> => {
    let latest = taken;
    // When the last renewal known to have landed was sent, on the monotonic clock.
    let confirmed = sent;
    let state: "held" | "lost" | "released" = "held";
    // When each renewal with no reply yet was sent, by the time it wrote.
    const unconfirmed = new Map<string, number>();
    let renewing = false;
    let released: Promise<void> | null = null;
    let stopBeats: () => void = () => undefined;
    let disarm: () => void = () => undefined;
    // Renewals and checks run one at a time, so neither works from a version the other has replaced.
    let queue: Promise<unknown> = Promise.resolve();
    const inTurn = <T>(work: () => Promise<T>): Promise<T> => {
      const next = queue.then(work);
      queue = next.catch(() => undefined);
      return next;
    };
    const lapsesIn = () => confirmed + durationS * 1000 - monotonic();
    const left = () => lapsesIn() - RUN_LEASE_MARGIN_MS;
    const end = (as: "lost" | "released") => {
      state = as;
      stopBeats();
      disarm();
    };
    const lose = () => {
      if (state !== "held") return;
      end("lost");
      heartbeat?.onLost(lapsesIn());
    };
    /** Only a confirmed renewal moves the deadline. It fires whatever a request in flight is doing. */
    const confirm = (record: LeaseRecord, at: number) => {
      latest = record;
      // A renewal sent after this one may still land.
      for (const [time, sentAt] of unconfirmed) if (sentAt <= at) unconfirmed.delete(time);
      confirmed = Math.max(confirmed, at);
      if (heartbeat === undefined || state !== "held") return;
      disarm();
      disarm = heartbeat.after(Math.max(0, left()), lose);
    };
    /** Hold the version S3 names when it is a renewal of this run's whose reply was lost. */
    const adopt = (current: S3LeaseRecord) => confirm(current, unconfirmed.get(current.renewTime) ?? confirmed);
    const renew = async (): Promise<void> => {
      if (state !== "held") return;
      // A beat that comes this late, after a stall, renews nothing: the lease is already given up for lost.
      if (left() <= 0) return lose();
      const sentAt = monotonic();
      const next = spec(clock(), latest.transitions, latest.lastCycle, acquired);
      // Two that wrote the same time cannot be told apart: the earlier one counts.
      if (!unconfirmed.has(next.renewTime)) unconfirmed.set(next.renewTime, sentAt);
      const w = await api.replace(next, latest.resourceVersion, () => state === "held" && left() > 0).catch(() => null);
      if (state !== "held") return;
      if (w?.ok) return confirm(w.record, sentAt);
      // The reply may have been lost, or another run may hold the lease: S3 has the answer.
      const now = await api.get().catch(() => undefined);
      if (state !== "held" || now === undefined) return;
      if (now === null || now.holder !== identity) return lose();
      if (now.resourceVersion !== latest.resourceVersion) adopt(now);
    };
    const giveUp = async (): Promise<void> => {
      const free = { ...spec(clock(), latest.transitions, latest.lastCycle), holder: null };
      // If-Match on this run's own write: a successor that took an expired lease is never cleared.
      const clear = async (version: string): Promise<{ readonly done: boolean; readonly error: unknown }> => {
        try {
          const w = await api.replace(free, version);
          // A write that landed without naming its version cleared the lease all the same.
          return { done: w.ok || w.reason === "failed", error: new Error("lease changed during its release") };
        } catch (error) {
          return { done: false, error };
        }
      };
      let tried = await clear(latest.resourceVersion);
      if (tried.done) return;
      // A renewal or this release may have landed without its reply. While the lease still names this run, the version
      // S3 holds now is this run's own.
      const current = await api.get().catch(() => undefined);
      if (current === null || (current !== undefined && current.holder !== identity)) return;
      if (current !== undefined) tried = await clear(current.resourceVersion);
      if (!tried.done) heartbeat?.onUnreleased(tried.error);
    };
    if (left() <= 0) {
      // The answer came too late to run on: the lease may already be another run's. If it is not, it is given back.
      end("released");
      const current = await api.get().catch(() => undefined);
      if (current?.holder && current.holder !== identity) return { status: "busy" };
      await giveUp();
      return { status: "unread" };
    }
    confirm(taken, sent);
    if (heartbeat !== undefined)
      stopBeats = heartbeat.every(RUN_LEASE_RENEW_MS, () => {
        if (renewing) return;
        renewing = true;
        void inTurn(renew).finally(() => {
          renewing = false;
        });
      });
    return {
      status: "held",
      stillHeld: () =>
        inTurn(async () => {
          if (state !== "held") return false;
          const current = await api.get().catch(() => undefined);
          // A read that failed says nothing about who holds it.
          if (state !== "held" || current === undefined) return false;
          if (current === null || current.holder !== identity) {
            lose();
            return false;
          }
          if (current.durationS !== durationS || current.transitions !== latest.transitions) return false;
          // Nobody else writes this run's name, so another version is a renewal whose reply was lost.
          if (current.resourceVersion !== latest.resourceVersion) adopt(current);
          return left() > 0;
        }),
      release: () => {
        if (released !== null) return released;
        // A lost lease is another run's to take: nothing is written to it.
        if (state === "lost") return Promise.resolve();
        end("released");
        // Not in turn: a renewal S3 is slow to answer would use up the time a stopped run has. Both writes name the
        // version they replace, so a renewal that lands first is read back and cleared, and a later one is refused.
        released = giveUp();
        return released;
      },
    };
  };
  let w: LeaseWrite;
  let now = clock();
  let sent = monotonic();
  try {
    const cur = await api.get();
    now = clock();
    sent = monotonic();
    if (cur === null) w = await api.create(spec(now, 0, null));
    // Both times are S3's, so this task's clock cannot end another run's lease early. Without S3's, the clock counts as
    // being as far ahead as a signed request allows.
    else if (cur.holder !== null && (cur.readMs ?? now - MAX_CLOCK_SKEW_MS) - cur.renewedMs < cur.durationS * 1000)
      return { status: "busy" };
    else w = await api.replace(spec(now, cur.transitions + 1, cur.lastCycle), cur.resourceVersion);
  } catch {
    // A write whose reply was lost: it landed if the lease now names this run.
    const back = await api.get().catch(() => null);
    return back !== null && back.holder === identity ? held(back, now, sent) : { status: "unread" };
  }
  if (w.ok) return held(w.record, now, sent);
  return w.reason === "conflict" ? { status: "busy" } : { status: "unread" };
}
