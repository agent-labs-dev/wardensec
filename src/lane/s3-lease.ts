// The lease on ECS, where there is no Kubernetes Lease object: the same LeaseApi (lease.ts) kept in one object of the
// state bucket, wardensec/<install id>/leases/<name>, and written only with S3's conditional writes. A create carries
// If-None-Match: "*", a replace carries If-Match on the ETag that was read, so of two writers working from the same
// read exactly one lands. The ETag is the resourceVersion. The bucket keeps every write as a locked version, so each
// renewal leaves a small record for the state retention.
//
// Two holders use it. The lane holds "lane" through LaneLease, exactly as it holds the Kubernetes Lease on EKS. The
// scanner takes "scanner" once at start (takeRunLease): a scheduled task that finds it held exits at once, which is
// what CronJob Forbid gives on EKS. A scanner process exits at the one-hour deadline, and its lease runs five minutes
// longer, so nobody takes it over while the holder can still write.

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
}

export interface S3LeaseApi extends LeaseApi {
  get(): Promise<S3LeaseRecord | null>;
}

/** The scanner's run lease outlives the process's one-hour deadline by five minutes. */
export const RUN_DEADLINE_MS = ECS_RUN_DEADLINE_MS;
export const RUN_LEASE_DURATION_S = 3900;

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
    duration_s: spec.durationS,
    transitions: spec.transitions,
    last_cycle: spec.lastCycle,
    acquire_time: spec.acquireTime,
    renew_time: spec.renewTime,
  };
  return new TextEncoder().encode(JSON.stringify(body));
}

// The holder's own time, held to at most one duration past S3's, so a holder with a clock far ahead cannot keep
// the lease for ever; S3's time alone when the writer's is unreadable.
function renewedAt(renewTime: string, durationS: number, modified: Date | null): number | null {
  const own = Date.parse(renewTime);
  if (modified === null) return Number.isFinite(own) ? own : null;
  const s3 = modified.getTime();
  return Number.isFinite(own) ? Math.max(s3, Math.min(own, s3 + durationS * 1000)) : s3;
}

function parseBody(bytes: Uint8Array, name: LeaseName, etag: string, modified: Date | null): S3LeaseRecord | null {
  let b: Partial<Record<keyof Body, unknown>>;
  try {
    b = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as typeof b;
  } catch {
    return null;
  }
  if (b === null || typeof b !== "object" || b.v !== 1 || b.name !== name) return null;
  const { holder, duration_s: d, transitions: t, last_cycle: cycle, renew_time: renew } = b;
  if (holder !== null && (typeof holder !== "string" || !HOLDER.test(holder))) return null;
  if (typeof d !== "number" || !Number.isInteger(d) || d < 1 || d > MAX_DURATION_S) return null;
  if (typeof t !== "number" || !Number.isInteger(t) || t < 0) return null;
  if (cycle !== null && (typeof cycle !== "string" || !CYCLE_ID.test(cycle))) return null;
  if (typeof renew !== "string") return null;
  const renewedMs = renewedAt(renew, d, modified);
  if (renewedMs === null) return null;
  return { holder, durationS: d, transitions: t, lastCycle: cycle, resourceVersion: etag, renewedMs };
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
      (object) => parseBody(object.body, o.name, object.etag, object.lastModified),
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
    async replace(spec, rv) {
      const bytes = bytesOf(o.name, spec);
      const r = await o.s3.putObjectIfMatch(o.bucket, key, bytes, rv, PUT);
      if (r.ok) return landed(spec, r);
      if (r.reason === "changed" && spec.holder !== null) {
        // A renewal whose reply was lost moved the ETag on. If the object still names this holder, the last write was
        // its own (nobody else writes that name), so it renews over what S3 holds now. Any other holder: lost.
        const cur = await get();
        if (cur !== null && cur.holder === spec.holder) {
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

const iso = (ms: number): string => new Date(ms).toISOString();

/**
 * The scanner's one try at its run lease at start. "busy": another run holds it and has not run out (by S3's time);
 * "unread": the lease could not be read or written, so no run may start. A held lease is given up when the run ends.
 */
export async function takeRunLease(
  api: S3LeaseApi,
  identity: string,
  clock: () => number,
  durationS = RUN_LEASE_DURATION_S,
): Promise<RunLeaseTake> {
  if (!HOLDER.test(identity)) throw new Error("holder identity is off its grammar");
  const spec = (now: number, transitions: number, lastCycle: string | null): LeaseSpec => ({
    holder: identity,
    durationS,
    transitions,
    lastCycle,
    acquireTime: iso(now),
    renewTime: iso(now),
  });
  const held = (record: LeaseRecord): RunLeaseTake => ({
    status: "held",
    async stillHeld() {
      const current = await api.get().catch(() => null);
      if (
        !current ||
        current.holder !== identity ||
        current.resourceVersion !== record.resourceVersion ||
        current.durationS !== durationS ||
        current.transitions !== record.transitions
      )
        return false;
      const age = clock() - current.renewedMs;
      return age >= 0 && age < durationS * 1000;
    },
    release: async () => {
      const now = clock();
      // If-Match on this run's own write: a successor that took an expired lease is never cleared.
      await api
        .replace({ ...spec(now, record.transitions, record.lastCycle), holder: null }, record.resourceVersion)
        .catch(() => undefined);
    },
  });
  let w: LeaseWrite;
  try {
    const cur = await api.get();
    const now = clock();
    if (cur === null) w = await api.create(spec(now, 0, null));
    else if (cur.holder !== null && now - cur.renewedMs < cur.durationS * 1000) return { status: "busy" };
    else w = await api.replace(spec(now, cur.transitions + 1, cur.lastCycle), cur.resourceVersion);
  } catch {
    // A write whose reply was lost: it landed if the lease now names this run.
    const back = await api.get().catch(() => null);
    return back !== null && back.holder === identity ? held(back) : { status: "unread" };
  }
  if (w.ok) return held(w.record);
  return w.reason === "conflict" ? { status: "busy" } : { status: "unread" };
}
