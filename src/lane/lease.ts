// The lane's lease: one replica drains, whatever Kubernetes does. `wardensec-lane` is a one-replica Deployment with
// the Recreate strategy, so two pods should never run at once. The holder identity is the pod's name and eight random
// hex digits; it is compared, never printed.

import { readFile } from "node:fs/promises";
import https from "node:https";
import { parseUnknown } from "../json/parse.js";

export const LEASE_NAMESPACE = "wardensec";
export const LEASE_NAME = "wardensec-lane";
export const LEASE_DURATION_S = 90;
export const LEASE_RENEW_MS = 20_000;
// A holder stops counting on its lease this long before anyone else could take it over.
export const LEASE_SAFETY_MS = 30_000;
export const EKS_LANE_TIMING = Object.freeze({ durationS: 15, safetyMs: 5_000, retryMs: 2_000 });
export const LAST_CYCLE_ANNOTATION = "wardensec.ai/lane-cycle";

export const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;
export const HOLDER = /^[a-z0-9]([a-z0-9.-]{0,62})-[0-9a-f]{8}$/;
const RESOURCE_VERSION = /^[0-9A-Za-z_.-]{1,64}$/;

export interface LeaseRecord {
  readonly holder: string | null;
  readonly durationS: number;
  readonly transitions: number;
  readonly lastCycle: string | null;
  readonly resourceVersion: string;
}

export interface LeaseSpec {
  readonly holder: string | null;
  readonly durationS: number;
  readonly transitions: number;
  readonly lastCycle: string | null;
  readonly acquireTime: string;
  readonly renewTime: string;
}

export type LeaseWrite =
  | { readonly ok: true; readonly record: LeaseRecord }
  | { readonly ok: false; readonly reason: "conflict" | "failed" };

/** The lane's one Lease object: read, create and replace by resourceVersion. Nothing else. */
export interface LeaseApi {
  get(): Promise<LeaseRecord | null>;
  create(spec: LeaseSpec): Promise<LeaseWrite>;
  replace(spec: LeaseSpec, resourceVersion: string): Promise<LeaseWrite>;
}

/** The pod's holder identity: its name, cut to the label grammar, and eight random hex digits. */
export function holderIdentity(podName: string | undefined, suffix: string): string {
  if (!/^[0-9a-f]{8}$/.test(suffix)) throw new Error("holder suffix is not eight hex digits");
  const base = (podName ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, "")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 50);
  return `${base === "" ? "lane" : base}-${suffix}`;
}

// Kubernetes MicroTime.
function microTime(ms: number): string {
  return new Date(ms).toISOString().replace(/\.(\d{3})Z$/, ".$1000Z");
}

export type LeaseLoss = "refused" | "taken" | "unrenewed";

export interface LaneLeaseOptions {
  readonly api: LeaseApi;
  readonly identity: string;
  readonly clock: () => number;
  readonly durationS?: number;
  readonly timing?: typeof EKS_LANE_TIMING;
}

export class LaneLease {
  private readonly api: LeaseApi;
  readonly identity: string;
  private readonly clock: () => number;
  private readonly durationS: number;
  private readonly safetyMs: number;
  readonly retryMs: number;
  private record: LeaseRecord | null = null;
  private heldSince: number | null = null;
  private renewedAt = 0;
  private observed: { rv: string; at: number } | null = null;
  private lostWhy: LeaseLoss | null = null;
  private restoredCycle: string | null = null;
  // Renewals and the release run one at a time: two writes from one holder on one resourceVersion would refuse each
  // other and read as a takeover.
  private queue: Promise<unknown> = Promise.resolve();

  constructor(o: LaneLeaseOptions) {
    if (!HOLDER.test(o.identity)) throw new Error("holder identity is off its grammar");
    this.api = o.api;
    this.identity = o.identity;
    this.clock = o.clock;
    this.durationS = o.timing?.durationS ?? o.durationS ?? LEASE_DURATION_S;
    this.safetyMs = o.timing?.safetyMs ?? LEASE_SAFETY_MS;
    this.retryMs = o.timing?.retryMs ?? LEASE_RENEW_MS;
  }

  /** Whether this pod may drain now: held, and renewed recently enough that nobody else can have taken it. */
  get held(): boolean {
    if (this.heldSince === null || this.lostWhy !== null) return false;
    if (this.clock() - this.renewedAt >= this.durationS * 1000 - this.safetyMs) {
      this.lostWhy = "unrenewed";
      return false;
    }
    return true;
  }

  /**
   * When this pod stops counting on the lease if no renewal succeeds before then (ms): the last successful renewal's
   * send time plus the duration less the safety margin.
   */
  get holdUntil(): number {
    return this.renewedAt + this.durationS * 1000 - this.safetyMs;
  }

  get lost(): LeaseLoss | null {
    void this.held;
    return this.lostWhy;
  }

  /** The last cycle the lease named when this pod took it: the window to restore. */
  get previousCycle(): string | null {
    return this.restoredCycle;
  }

  private spec(lastCycle: string | null, transitions: number, acquired: number): LeaseSpec {
    const now = this.clock();
    return {
      holder: this.identity,
      durationS: this.durationS,
      transitions,
      lastCycle,
      acquireTime: microTime(acquired),
      renewTime: microTime(now),
    };
  }

  private took(r: LeaseRecord, at: number): void {
    this.record = r;
    this.heldSince = at;
    this.renewedAt = at;
    this.lostWhy = null;
  }

  /** One attempt to take the lease. True when this pod holds it afterwards. */
  async tryAcquire(): Promise<boolean> {
    if (this.held) return true;
    let cur: LeaseRecord | null;
    try {
      cur = await this.api.get();
    } catch {
      return false;
    }
    // Start the observation only after the read, including any credential refresh, has completed.
    const now = this.clock();
    if (cur === null) {
      const w = await this.write(() => this.api.create(this.spec(null, 0, now)));
      if (!w.ok) return false;
      this.restoredCycle = null;
      this.took(w.record, now);
      return this.held;
    }
    const mine = cur.holder === this.identity;
    if (!mine && cur.holder !== null) {
      if (this.observed === null || this.observed.rv !== cur.resourceVersion) {
        this.observed = { rv: cur.resourceVersion, at: now };
        return false;
      }
      if (now - this.observed.at < Math.max(cur.durationS, 1) * 1000) return false;
    }
    const transitions = mine ? cur.transitions : cur.transitions + 1;
    const w = await this.write(() => this.api.replace(this.spec(cur.lastCycle, transitions, now), cur.resourceVersion));
    if (!w.ok) return false;
    this.restoredCycle = cur.lastCycle;
    this.observed = null;
    this.took(w.record, now);
    return this.held;
  }

  /** Renew, naming the cycle that just finished when there is one. False when the lease is lost. */
  renew(lastCycle?: string): Promise<boolean> {
    const next = this.queue.then(() => this.renewNow(lastCycle));
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async renewNow(lastCycle?: string): Promise<boolean> {
    if (!this.held || this.record === null || this.heldSince === null) return false;
    const r = this.record;
    const cycle = lastCycle !== undefined && CYCLE_ID.test(lastCycle) ? lastCycle : r.lastCycle;
    // The renewal counts from when it was sent: an observer may have seen the old version until then.
    const sentAt = this.clock();
    const w = await this.write(() =>
      this.api.replace(this.spec(cycle, r.transitions, this.heldSince ?? this.clock()), r.resourceVersion),
    );
    if (w.ok) {
      if (!this.held) return false;
      this.record = w.record;
      this.renewedAt = sentAt;
      return true;
    }
    if (w.reason === "conflict") {
      // Someone else wrote the lease: it is not ours to count on any more.
      this.lostWhy = "taken";
      return false;
    }
    // A failed call: still held until the safety margin runs out.
    return this.held;
  }

  /** Give the lease up (holder cleared), so a successor takes it at once. Best effort. */
  release(lastCycle?: string): Promise<void> {
    const next = this.queue.then(() => this.releaseNow(lastCycle));
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async releaseNow(lastCycle?: string): Promise<void> {
    const r = this.record;
    const wasHeld = this.held;
    this.lostWhy = "refused";
    this.heldSince = null;
    if (r === null || !wasHeld) return;
    const now = this.clock();
    const cycle = lastCycle !== undefined && CYCLE_ID.test(lastCycle) ? lastCycle : r.lastCycle;
    await this.write(() =>
      this.api.replace(
        {
          holder: null,
          durationS: this.durationS,
          transitions: r.transitions,
          lastCycle: cycle,
          acquireTime: microTime(now),
          renewTime: microTime(now),
        },
        r.resourceVersion,
      ),
    );
  }

  private async write(f: () => Promise<LeaseWrite>): Promise<LeaseWrite> {
    try {
      return await f();
    } catch {
      return { ok: false, reason: "failed" };
    }
  }
}

// ---- The Lease object on the wire ----

/** The Lease's body for a create or a replace. */
export function leaseBody(spec: LeaseSpec, resourceVersion?: string): Record<string, unknown> {
  return {
    apiVersion: "coordination.k8s.io/v1",
    kind: "Lease",
    metadata: {
      name: LEASE_NAME,
      namespace: LEASE_NAMESPACE,
      labels: { app: "wardensec-lane", "app.kubernetes.io/part-of": "wardensec" },
      ...(spec.lastCycle === null ? {} : { annotations: { [LAST_CYCLE_ANNOTATION]: spec.lastCycle } }),
      ...(resourceVersion === undefined ? {} : { resourceVersion }),
    },
    spec: {
      ...(spec.holder === null ? {} : { holderIdentity: spec.holder }),
      leaseDurationSeconds: spec.durationS,
      acquireTime: spec.acquireTime,
      renewTime: spec.renewTime,
      leaseTransitions: spec.transitions,
    },
  };
}

const obj = (v: unknown): Record<string, unknown> | null =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

/** A Lease as the API server returned it, held to its shapes; null when it is not one. */
export function parseLease(v: unknown): LeaseRecord | null {
  const o = obj(v);
  const meta = obj(o?.metadata);
  const spec = obj(o?.spec) ?? {};
  if (o === null || meta === null || meta.name !== LEASE_NAME) return null;
  const rv = meta.resourceVersion;
  if (typeof rv !== "string" || !RESOURCE_VERSION.test(rv)) return null;
  const holder = typeof spec.holderIdentity === "string" && spec.holderIdentity !== "" ? spec.holderIdentity : null;
  const d = spec.leaseDurationSeconds;
  const t = spec.leaseTransitions;
  const cycle = obj(meta.annotations)?.[LAST_CYCLE_ANNOTATION];
  return {
    holder,
    durationS: typeof d === "number" && Number.isInteger(d) && d > 0 && d <= 3600 ? d : LEASE_DURATION_S,
    transitions: typeof t === "number" && Number.isInteger(t) && t >= 0 ? t : 0,
    lastCycle: typeof cycle === "string" && CYCLE_ID.test(cycle) ? cycle : null,
    resourceVersion: rv,
  };
}

export const LEASE_PATH = `/apis/coordination.k8s.io/v1/namespaces/${LEASE_NAMESPACE}/leases`;

/** What one HTTP exchange with the API server answered. */
export interface LeaseHttp {
  request(method: "GET" | "POST" | "PUT", path: string, body?: string): Promise<{ status: number; body: unknown }>;
}

/** Only the lane Lease can be read or written. A disputed renewal gets at most one conditional retry. */
export function leaseApi(http: LeaseHttp): LeaseApi {
  const one = `${LEASE_PATH}/${LEASE_NAME}`;
  const conflict = { ok: false, reason: "conflict" } as const;
  const failed = { ok: false, reason: "failed" } as const;
  const answer = (r: { status: number; body: unknown }, spec: LeaseSpec): LeaseWrite => {
    if (r.status === 409) return conflict;
    if (r.status !== 200 && r.status !== 201) return failed;
    const record = parseLease(r.body);
    if (!record) return failed;
    return record.holder === spec.holder && record.transitions === spec.transitions ? { ok: true, record } : conflict;
  };
  const read = async () => {
    const r = await http.request("GET", one);
    if (r.status === 404) return null;
    const record = r.status === 200 ? parseLease(r.body) : null;
    if (!record) throw new Error("lease read failed");
    return { record, spec: obj(obj(r.body)?.spec) };
  };
  return {
    async get() {
      return (await read())?.record ?? null;
    },
    async create(spec) {
      return answer(await http.request("POST", LEASE_PATH, JSON.stringify(leaseBody(spec))), spec);
    },
    async replace(spec, rv) {
      const put = (version: string, next = spec) => http.request("PUT", one, JSON.stringify(leaseBody(next, version)));
      const first = await put(rv).catch(() => null);
      if (first && first.status !== 409 && first.status !== 408 && first.status < 500) return answer(first, spec);
      const refusal = first?.status === 409 ? conflict : failed;
      if (spec.holder === null) return refusal;
      let current: Awaited<ReturnType<typeof read>>;
      try {
        current = await read();
      } catch {
        return refusal;
      }
      if (!current || current.record.holder !== spec.holder || current.spec?.leaseTransitions !== spec.transitions)
        return conflict;
      const { record } = current;
      if (record.resourceVersion === rv) return refusal;
      // A timed-out PUT may have landed. Prove the exact renewal before adopting its new version.
      if (
        first?.status !== 409 &&
        current.spec.renewTime === spec.renewTime &&
        current.spec.acquireTime === spec.acquireTime &&
        record.durationS === spec.durationS &&
        record.lastCycle === spec.lastCycle
      )
        return { ok: true, record };
      // A previous reply may have been lost after the completed cycle was named. A heartbeat
      // with the old local record must not erase that checkpoint.
      const latest =
        record.lastCycle && (!spec.lastCycle || record.lastCycle.slice(0, 16) > spec.lastCycle.slice(0, 16))
          ? { ...spec, lastCycle: record.lastCycle }
          : spec;
      const retry = await put(record.resourceVersion, latest).catch(() => null);
      return retry ? answer(retry, latest) : failed;
    },
  };
}

const LEASE_MAX_BYTES = 64 * 1024;
export const LEASE_TIMEOUT_MS = 5_000;

/** The in-cluster HTTP exchange: the projected token and CA of the pod, the API server from the environment. */
export async function inClusterLeaseHttp(
  env: NodeJS.ProcessEnv,
  dir = "/var/run/secrets/kubernetes.io/serviceaccount",
): Promise<LeaseHttp> {
  const host = env.KUBERNETES_SERVICE_HOST;
  const port = Number(env.KUBERNETES_SERVICE_PORT ?? "443");
  if (host === undefined || host === "" || !Number.isInteger(port) || port <= 0) {
    throw new Error("not in cluster: KUBERNETES_SERVICE_HOST/PORT unset");
  }
  const ca = await readFile(`${dir}/ca.crt`);
  const agent = new https.Agent({ ca, keepAlive: true, maxSockets: 2 });
  return {
    async request(method, path, body) {
      if (path !== LEASE_PATH && path !== `${LEASE_PATH}/${LEASE_NAME}`)
        throw new Error("not the live-event reader's lease");
      // The projected token rotates on disk: read it for every call.
      const token = (await readFile(`${dir}/token`, "utf8")).trim();
      return new Promise((resolve, reject) => {
        const req = https.request(
          {
            method,
            host,
            port,
            path,
            agent,
            signal: AbortSignal.timeout(LEASE_TIMEOUT_MS),
            headers: {
              Authorization: `Bearer ${token}`,
              Accept: "application/json",
              ...(body === undefined ? {} : { "Content-Type": "application/json" }),
            },
          },
          (res) => {
            const chunks: Buffer[] = [];
            let size = 0;
            res.on("data", (c: Buffer) => {
              size += c.length;
              if (size > LEASE_MAX_BYTES) res.destroy(new Error("lease answer too large"));
              else chunks.push(c);
            });
            res.on("error", reject);
            res.on("end", () => {
              let parsed: unknown;
              try {
                parsed = parseUnknown(Buffer.concat(chunks).toString("utf8"));
              } catch {
                parsed = undefined;
              }
              resolve({ status: res.statusCode ?? 0, body: parsed });
            });
          },
        );
        req.on("error", reject);
        req.end(body);
      });
    },
  };
}
