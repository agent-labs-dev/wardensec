// The stopped-run sweep. Only the run whose write wins counts it.

import { createHash } from "node:crypto";
import { z } from "zod";
import type { RunId } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import type { RunStart } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { type RunListing, ulidTimeMs as ulidMs } from "../state/s3.js";
import { bounded, CAPS, ORDERS } from "./bounded.js";
import { errorInfo } from "./errors.js";
import { logId } from "./fields.js";
import type { ObsLog } from "./log.js";
import { DiedRun } from "./telemetry.js";
import { untrusted } from "./untrusted.js";

export type DiedCause = DiedRun["cause"];

// The window the sweep lists (by ULID time of the run id) and the slack past the active deadline before a marker with
// no manifest counts as a death rather than a run in flight.
export const DIED_WINDOW_MS = 48 * 3600_000;
export const DIED_GRACE_MS = 10 * 60_000;
// Markers and Jobs examined per sweep.
export const DIED_SWEEP_MAX = 24;
// How far a marker's ULID time may sit outside its Job's start and failure times and still be taken as that Job's: the
// marker is minted on the pod's clock, the Job's times on the API server's.
export const DIED_START_SLACK_MS = 5 * 60_000;
// Markers read to tell whether a failed Job wrote one.
export const DIED_WINDOW_READS = 4;
// The scan CronJobs by name, and the profile each runs; the chart's is `wardensec`
// (charts/wardensec/templates/cronjobs.yaml). The log profile has no CronJob of its own: it runs in that pod's due list.
export const SCAN_CRONJOBS: Readonly<Record<string, RunProfile>> = Object.freeze({
  wardensec: "full",
});

// ---- What the sweep reads of a Job and a pod ----

const Owner = z.looseObject({ kind: z.string().optional(), name: z.string().optional() });
const Terminated = z.looseObject({ reason: z.string().optional(), exitCode: z.number().optional() });
const ContainerState = z.looseObject({ terminated: Terminated.optional() });

const JobView = z.looseObject({
  metadata: z
    .looseObject({
      name: z.string().optional(),
      uid: z.string().optional(),
      creationTimestamp: z.string().optional(),
      ownerReferences: z.array(Owner).optional(),
    })
    .optional(),
  status: z
    .looseObject({
      startTime: z.string().optional(),
      conditions: z
        .array(
          z.looseObject({
            type: z.string().optional(),
            status: z.string().optional(),
            reason: z.string().optional(),
            lastTransitionTime: z.string().optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});

const PodView = z.looseObject({
  metadata: z.looseObject({ name: z.string().optional(), ownerReferences: z.array(Owner).optional() }).optional(),
  status: z
    .looseObject({
      reason: z.string().optional(),
      conditions: z.array(z.looseObject({ type: z.string().optional(), reason: z.string().optional() })).optional(),
      containerStatuses: z
        .array(z.looseObject({ state: ContainerState.optional(), lastState: ContainerState.optional() }))
        .optional(),
    })
    .optional(),
});

export interface JobFacts {
  name: string;
  uid: string | null;
  created_ms: number | null;
  start_ms: number | null;
  // The Failed condition, when it is True: when, and the controller's reason (DeadlineExceeded, BackoffLimitExceeded).
  failed_ms: number | null;
  failed_reason: string | null;
  cronjob: string | null;
}

export interface PodFacts {
  name: string;
  job: string | null;
  reason: string | null;
  disruption: string | null;
  terminated: { reason: string | null; exit: number | null }[];
}

const UID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function ms(at: string | undefined): number | null {
  if (at === undefined) return null;
  const t = Date.parse(at);
  return Number.isFinite(t) ? t : null;
}

export function parseJobs(items: readonly unknown[]): JobFacts[] {
  return items.flatMap((raw) => {
    const j = JobView.safeParse(raw);
    const name = j.success ? j.data.metadata?.name : undefined;
    if (!j.success || name === undefined) return [];
    const failed = (j.data.status?.conditions ?? []).find((c) => c.type === "Failed" && c.status === "True");
    const uid = j.data.metadata?.uid;
    const cron = (j.data.metadata?.ownerReferences ?? []).find((o) => o.kind === "CronJob");
    return [
      {
        name,
        uid: uid !== undefined && UID_RE.test(uid) ? uid : null,
        created_ms: ms(j.data.metadata?.creationTimestamp),
        start_ms: ms(j.data.status?.startTime),
        failed_ms: failed === undefined ? null : (ms(failed.lastTransitionTime) ?? 0),
        failed_reason: failed?.reason ?? null,
        cronjob: cron?.name ?? null,
      },
    ];
  });
}

export function parsePods(items: readonly unknown[]): PodFacts[] {
  return items.flatMap((raw) => {
    const p = PodView.safeParse(raw);
    const name = p.success ? p.data.metadata?.name : undefined;
    if (!p.success || name === undefined) return [];
    const job = (p.data.metadata?.ownerReferences ?? []).find((o) => o.kind === "Job")?.name ?? null;
    const disruption = (p.data.status?.conditions ?? []).find((c) => c.type === "DisruptionTarget")?.reason ?? null;
    const terminated = (p.data.status?.containerStatuses ?? []).flatMap((s) =>
      [s.state?.terminated, s.lastState?.terminated].flatMap((t) =>
        t === undefined ? [] : [{ reason: t.reason ?? null, exit: t.exitCode ?? null }],
      ),
    );
    return [{ name, job, reason: p.data.status?.reason ?? null, disruption, terminated }];
  });
}

// The Job a pod belongs to: its owner reference when the pod is still listed, else the name the Job controller gave it
// (`<job>-<5 characters>`), which is all a garbage-collected pod leaves in the marker.
const POD_SUFFIX_RE = /^(.+)-[a-z0-9]{5}$/;

export function jobOfPod(podName: string, pods: readonly PodFacts[] | null): string | null {
  const listed = pods?.find((p) => p.name === podName);
  if (listed?.job !== undefined && listed.job !== null) return listed.job;
  return POD_SUFFIX_RE.exec(podName)?.[1] ?? null;
}

const EVICTED = new Set(["EvictionByEvictionAPI", "TerminationByKubelet"]);
const NODE_LOST = new Set(["DeletionByPodGC", "DeletionByTaintManager"]);

// The cause, most specific first (observability section 8 item 5): a container the kernel killed for memory; a pod
// evicted; a pod whose node went; the Job's deadline; any other failure; else unknown.
export function diedCause(job: JobFacts | undefined, pods: readonly PodFacts[]): DiedCause {
  const terminated = pods.flatMap((p) => p.terminated);
  if (terminated.some((t) => t.reason === "OOMKilled")) return "oom_killed";
  if (pods.some((p) => p.reason === "Evicted" || (p.disruption !== null && EVICTED.has(p.disruption)))) {
    return "evicted";
  }
  if (pods.some((p) => p.reason === "NodeLost" || (p.disruption !== null && NODE_LOST.has(p.disruption)))) {
    return "node_lost";
  }
  if (job?.failed_reason === "DeadlineExceeded") return "deadline_exceeded";
  if (terminated.some((t) => t.reason === "Error" || (t.exit !== null && t.exit !== 0))) return "error_exit";
  if (job?.failed_reason === "BackoffLimitExceeded") return "error_exit";
  return "unknown";
}

// The run id of a Job that died before its tick minted one: the Job's creation time, and randomness from its uid, so
// every finder derives the same id and the write-once record keeps the death to one finder.
export function startDeathRunId(uid: string, createdMs: number): RunId {
  const seed = createHash("sha256").update(`wardensec.died.start\0${uid}`).digest();
  return ulid(createdMs, seed.subarray(0, 10));
}

// ---- The sweep ----

export interface SweepStore {
  listRunsSince(sinceMs: number, maxKeys?: number): Promise<{ runs: RunListing[]; truncated: boolean }>;
  getRunStart(runId: RunId): Promise<RunStart | null>;
  getDied(runId: RunId): Promise<DiedRun | null>;
  putDied(record: DiedRun, foundId: string): Promise<"won" | "lost">;
}

// The Jobs and pods of the Warden namespace, raw; null when they could not be read.
export interface ClusterReads {
  jobs(): Promise<readonly unknown[] | null>;
  pods(): Promise<readonly unknown[] | null>;
}

export interface SweepInput {
  stores: readonly (readonly [RunProfile, SweepStore])[];
  cluster: ClusterReads;
  own: RunId;
  ownPod: string | null;
  now: number;
  deadline_ms: number;
  log: ObsLog;
  max?: number;
  signal?: AbortSignal;
  // The id that keys the obs/ copy by when it was found. A ULID of `now` unless a test pins it.
  foundId?: (now: number) => string;
}

export interface SweepResult {
  // Every record this run wrote and won, and the bounded view the telemetry record carries (cap 64, by started).
  won: DiedRun[];
  died: DiedRun[];
  died_elided: number;
  // The cause of every death this sweep examined, won or not, for the RUN_STOPPED the baseline step raises.
  causes: Map<RunId, DiedCause>;
  // The records won for Jobs that died before writing a marker: each is one RUN_STOPPED `stopped_before: "start"`.
  started: DiedRun[];
}

function iso(atMs: number): string {
  return new Date(atMs).toISOString();
}

export async function sweepDied(input: SweepInput): Promise<SweepResult> {
  const { log } = input;
  const max = input.max ?? DIED_SWEEP_MAX;
  const foundId = input.foundId ?? ((now: number) => ulid(now));
  const result: SweepResult = { won: [], died: [], died_elided: 0, causes: new Map(), started: [] };
  let used = 0;
  const spend = (): boolean => {
    if (used >= max || input.signal?.aborted === true) return false;
    used += 1;
    return true;
  };

  // Every profile's markers in the window. A profile that cannot be listed is skipped, and the start-death check is
  // skipped with it: a marker it would have shown could be the one that explains a failed Job.
  const listings: { profile: RunProfile; store: SweepStore; runs: RunListing[] }[] = [];
  let allListed = true;
  for (const [profile, store] of input.stores) {
    try {
      const listed = await store.listRunsSince(input.now - DIED_WINDOW_MS);
      if (listed.truncated) allListed = false;
      listings.push({ profile, store, runs: listed.runs });
    } catch (e) {
      allListed = false;
      log.warn("died.listing.unreadable", { profile, error: errorInfo(e) });
    }
  }

  let jobs: JobFacts[] | null | undefined;
  let pods: PodFacts[] | null | undefined;
  const readJobs = async (): Promise<JobFacts[] | null> => {
    if (jobs !== undefined) return jobs;
    try {
      const raw = await input.cluster.jobs();
      jobs = raw === null ? null : parseJobs(raw);
    } catch {
      jobs = null;
    }
    if (jobs === null) log.warn("died.jobs.unreadable", { what: "jobs" });
    return jobs;
  };
  const readPods = async (): Promise<PodFacts[] | null> => {
    if (pods !== undefined) return pods;
    try {
      const raw = await input.cluster.pods();
      pods = raw === null ? null : parsePods(raw);
    } catch {
      pods = null;
    }
    if (pods === null) log.warn("died.jobs.unreadable", { what: "pods" });
    return pods;
  };
  const causeOf = async (jobName: string | null): Promise<{ cause: DiedCause; job_found: boolean }> => {
    const js = await readJobs();
    const job = jobName === null || js === null ? undefined : js.find((j) => j.name === jobName);
    if (job === undefined) return { cause: "unknown", job_found: false };
    const ps = (await readPods()) ?? [];
    return {
      cause: diedCause(job, jobName === null ? [] : ps.filter((p) => jobOfPod(p.name, ps) === jobName)),
      job_found: true,
    };
  };
  const record = async (
    store: SweepStore,
    rec: DiedRun,
    stoppedBefore: "manifest" | "start",
    job?: string,
  ): Promise<boolean> => {
    let outcome: "won" | "lost";
    try {
      outcome = await store.putDied(rec, foundId(input.now));
    } catch (e) {
      log.warn("died.record.unwritten", { run_id: logId("run_id", rec.run_id), error: errorInfo(e) });
      return false;
    }
    result.causes.set(rec.run_id, rec.cause);
    log.info("died.found", {
      run_id: logId("run_id", rec.run_id),
      cause: rec.cause,
      job_found: rec.job_found,
      stopped_before: stoppedBefore,
      won: outcome === "won",
      ...(job === undefined ? {} : { job: untrusted(job) }),
    });
    if (outcome === "won") result.won.push(rec);
    return outcome === "won";
  };

  // 1. Markers past the deadline with no manifest and no died record: oldest first.
  const settled = input.now - input.deadline_ms - DIED_GRACE_MS;
  const candidates = listings
    .flatMap((l) =>
      l.runs
        .filter(
          (r) => r.started && !r.manifest && r.died !== true && r.run_id !== input.own && ulidMs(r.run_id) <= settled,
        )
        .map((r) => ({ ...l, run: r })),
    )
    .sort((a, b) => (a.run.run_id < b.run.run_id ? -1 : a.run.run_id > b.run.run_id ? 1 : 0));
  let unread = 0;
  for (const c of candidates) {
    if (!spend()) {
      unread += 1;
      continue;
    }
    let start: RunStart | null = null;
    try {
      start = await c.store.getRunStart(c.run.run_id);
    } catch (e) {
      log.warn("died.marker.unreadable", { run_id: logId("run_id", c.run.run_id), error: errorInfo(e) });
    }
    const podName = start?.pod_name ?? null;
    const { cause, job_found } = await causeOf(podName === null ? null : jobOfPod(podName, await readPods()));
    const rec = DiedRun.safeParse({
      v: 1,
      run_id: c.run.run_id,
      profile: start?.profile ?? c.profile,
      started: start?.started ?? iso(ulidMs(c.run.run_id)),
      found_by: input.own,
      cause,
      job_found,
    });
    if (!rec.success) continue;
    await record(c.store, rec.data, "manifest");
  }

  // 2. Jobs of the scan CronJob that failed with no marker of their own: they died before writing anything.
  const storeOf = (p: RunProfile): SweepStore | undefined => input.stores.find(([q]) => q === p)?.[1];
  const js = allListed ? await readJobs() : null;
  if (js !== null) {
    const ownJob = input.ownPod === null ? null : jobOfPod(input.ownPod, await readPods());
    const failed = js.filter(
      (j) =>
        j.cronjob !== null &&
        Object.hasOwn(SCAN_CRONJOBS, j.cronjob) &&
        j.failed_ms !== null &&
        j.uid !== null &&
        j.created_ms !== null &&
        j.created_ms >= input.now - DIED_WINDOW_MS &&
        j.name !== ownJob,
    );
    for (const job of failed) {
      if (!spend()) {
        unread += 1;
        continue;
      }
      const profile = SCAN_CRONJOBS[job.cronjob ?? ""];
      const store = profile === undefined ? undefined : storeOf(profile);
      if (profile === undefined || store === undefined) continue;
      const id = startDeathRunId(job.uid ?? "", job.created_ms ?? 0);
      // Already recorded by an earlier run: the Job stays in the CronJob's history, its death is found once.
      try {
        if ((await store.getDied(id)) !== null) continue;
      } catch (e) {
        log.warn("died.marker.unreadable", { run_id: logId("run_id", id), error: errorInfo(e) });
        continue;
      }
      const from = (job.start_ms ?? job.created_ms ?? 0) - DIED_START_SLACK_MS;
      const to = (job.failed_ms ?? input.now) + DIED_START_SLACK_MS;
      const inWindow = listings.flatMap((l) =>
        l.runs
          .filter((r) => r.started && ulidMs(r.run_id) >= from && ulidMs(r.run_id) <= to)
          .map((r) => ({ store: l.store, run_id: r.run_id })),
      );
      // A marker in the window is read to see whose it is. One that cannot be read may be this Job's, and so may one
      // past the read cap: either way, silence.
      let explained = inWindow.length > DIED_WINDOW_READS;
      for (const m of explained ? [] : inWindow) {
        try {
          const start = await m.store.getRunStart(m.run_id);
          const pod = start?.pod_name;
          if (start === null || pod === undefined || jobOfPod(pod, await readPods()) === job.name) explained = true;
        } catch (e) {
          log.warn("died.marker.unreadable", { run_id: logId("run_id", m.run_id), error: errorInfo(e) });
          explained = true;
        }
        if (explained) break;
      }
      if (explained) continue;
      const { cause } = await causeOf(job.name);
      const rec = DiedRun.safeParse({
        v: 1,
        run_id: id,
        profile,
        started: iso(job.start_ms ?? job.created_ms ?? 0),
        found_by: input.own,
        cause,
        job_found: true,
      });
      if (!rec.success) continue;
      if (await record(store, rec.data, "start", job.name)) result.started.push(rec.data);
    }
  }

  if (unread > 0) log.warn("died.markers.truncated", { unread, budget: max });
  const view = bounded(result.won, CAPS.died, ORDERS.died);
  result.died = view.items;
  result.died_elided = view.elided;
  return result;
}
