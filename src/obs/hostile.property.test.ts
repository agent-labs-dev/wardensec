import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { receipt as sampleReceipt } from "../model/__fixtures__/samples.js";
import type { RunId } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { ulid } from "../model/ulid.js";
import { HOSTILE_TEXT, HOSTILE_TOKENS as SHARED_HOSTILE_TOKENS } from "../quarantine/hostile-corpus.js";
import type { StepRecord } from "../run/exit.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../run/gate.js";
import { BUCKET, fakeBucket, INSTANCE } from "../state/__fixtures__/fakes.js";
import { StateStore, ulidTimeMs } from "../state/s3.js";
import { Rand } from "../testing/rng.js";
import { baseDraft } from "./__fixtures__/telemetry.js";
import { RunCapture } from "./capture.js";
import { contributionOf } from "./counters.js";
import { DIED_GRACE_MS, sweepDied } from "./died.js";
import { MemorySampler, type SamplerTimers } from "./memory.js";
import { buildTelemetry, RunTelemetry } from "./telemetry.js";

// Attacker-writable text never shapes what observability writes (B2 and B3). Every case builds one input twice: clean,
// and with every field an intruder can write replaced from the hostile corpus — the error a step threw, the error codes
// a collector got back, the names and reasons of the Jobs and pods the stopped-run sweep reads, and the pod a start
// marker names. What observability writes from each, the telemetry record, the counters contribution, the died records
// and the log lines, is then masked of its counts and its Untrusted hashes, and must be byte-identical to the clean
// one, with no hostile byte in it.
//
// Prometheus text, OTLP JSON and embedded-metric lines join this suite with the slices that produce them. The planted
// text is the shared hostile corpus.

// The shared hostile corpus (src/quarantine/hostile-corpus.ts): free text, and what a field typed as a token can carry
// at most.
const HOSTILE: readonly string[] = HOSTILE_TEXT;
const HOSTILE_TOKENS: readonly string[] = SHARED_HOSTILE_TOKENS;

const TOKEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:/*+=-";

function hostileText(rand: Rand): string {
  if (rand.chance(0.6)) return rand.pick(HOSTILE);
  const n = rand.int(1, 64);
  return Array.from({ length: n }, () =>
    String.fromCodePoint(rand.pick([rand.int(0, 0x7f), rand.int(0x80, 0x2fff)])),
  ).join("");
}

function hostileToken(rand: Rand): string {
  if (rand.chance(0.5)) return rand.pick(HOSTILE_TOKENS);
  return Array.from({ length: rand.int(1, 128) }, () => rand.pick([...TOKEN_CHARS])).join("");
}

// Counts and Untrusted hashes are what may differ; everything else is the record's shape and its closed words.
function mask(value: unknown): string {
  return JSON.stringify(value, (k, v: unknown) => {
    if (k === "time" || k === "pid" || k === "hostname") return undefined;
    if (typeof v === "number") return 0;
    if (v !== null && typeof v === "object" && !Array.isArray(v)) {
      const keys = Object.keys(v).sort();
      if (keys.join(",") === "class,h,len") return "<untrusted>";
    }
    return v;
  });
}

function expectNoHostileBytes(output: string, planted: readonly string[]): void {
  for (const p of planted) {
    // Short or token-alphabet pieces can occur by chance (a bare "x" or "Z"); the marks are the distinctive ones.
    if (p.length < 8) continue;
    expect(output.includes(p), JSON.stringify(p.slice(0, 40))).toBe(false);
    if (p.length > 24) expect(output.includes(p.slice(0, 24)), JSON.stringify(p.slice(0, 24))).toBe(false);
  }
}

function capturingLog() {
  const lines: string[] = [];
  const log = createObsLogger({
    level: "debug",
    destination: { write: (l: string) => lines.push(l) > 0 } as never,
  });
  return { log, lines };
}

const stillTimers: SamplerTimers = { setInterval: () => ({}), clearInterval: () => undefined };
const T0 = Date.parse("2026-10-19T06:00:00.000Z");
const iso = (ms: number): string => new Date(T0 + ms).toISOString();
const spanId = (path: string): string => createHash("sha256").update(`span\0${path}`).digest("hex").slice(0, 16);

// ---- The telemetry record and the counters contribution ----

interface StepInput {
  code: string;
  thrown: { name: string; message: string };
  receiptCodes: string[];
}

function telemetryOf(input: StepInput): { record: RunTelemetry; counters: unknown } {
  const capture = new RunCapture({
    memory: new MemorySampler({ timers: stillTimers, observeGc: null }),
    heapLimitMb: () => 1536,
    containerLimitMb: () => 2560,
  });
  capture.begin(T0);
  const failed: StepRecord = {
    step: 3,
    name: "collect_aws",
    started: iso(1500),
    duration_ms: 20,
    wall_ms: 1000,
    outcome: "failed",
    state: "FAILED",
    error_code: input.code,
  };
  capture.step(failed, Object.assign(new Error(input.thrown.message), { name: input.thrown.name }));
  const receipts: CollectorReceipt[] = input.receiptCodes.map((code, i) => ({
    ...sampleReceipt(),
    status: "PARTIAL",
    reason: "AccessDenied",
    next_token_exhausted: false,
    duration_ms: 100 + i,
    errors: [{ api: "iam:ListUsers", code, count: 1 + i }],
  }));
  for (const [i, r] of receipts.entries()) capture.receipt(r, T0 + 2000 + i);
  capture.settle(receipts);
  const parts = capture.parts({ spanId });
  capture.end();
  const d = baseDraft();
  d.steps = parts.steps;
  d.memory = parts.memory;
  d.collect = { ...d.collect, ...parts.collect };
  const record = RunTelemetry.parse(buildTelemetry(d, { scopeSize: parts.scope_size }));
  return { record, counters: contributionOf(record, "FAILED", []) };
}

describe("telemetry and counters under hostile errors", () => {
  it("are the clean run's bytes but for counts and hashes, with no hostile byte in them", () => {
    // The clean twin's error is one no closed list names either, so both fold the same way: hostile text is treated
    // exactly as any unknown text, and moves nothing but counts and hashes.
    const clean = telemetryOf({
      code: "SomeUnlistedCode",
      thrown: { name: "SomeUnlistedError", message: "a plain message" },
      receiptCodes: ["SomeUnlistedCode", "SomeUnlistedCode"],
    });
    for (let i = 0; i < 60; i += 1) {
      const rand = new Rand(7300 + i);
      const planted = [hostileText(rand), hostileText(rand), hostileToken(rand), hostileToken(rand)];
      const hostile = telemetryOf({
        code: planted[2] as string,
        thrown: { name: planted[0] as string, message: planted[1] as string },
        receiptCodes: [planted[3] as string, planted[2] as string],
      });
      const out = JSON.stringify(hostile);
      expectNoHostileBytes(out, planted);
      expect(mask(hostile.record), `case ${i}`).toBe(mask(clean.record));
      expect(mask(hostile.counters), `case ${i}`).toBe(mask(clean.counters));
    }
  });
});

// ---- The died records and the sweep's log lines ----

const NOW = Date.parse("2026-10-19T12:00:00.000Z");
const OLD = NOW - RUN_ACTIVE_DEADLINE_MS - DIED_GRACE_MS - 60_000;
const UID = "7d1f3c2a-9b8e-4f6d-8a5c-1e2b3c4d5e6f";

interface SweepInput {
  jobName: string;
  podSuffix: string;
  startJob: string;
  reason: string;
  disruption: string;
}

async function sweepOf(input: SweepInput): Promise<{ records: unknown[]; lines: string[]; objects: string }> {
  const bucket = fakeBucket();
  const { log, lines } = capturingLog();
  const full = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log });
  const dead: RunId = ulid(OLD, new Uint8Array(10));
  const pod = `${input.jobName}-${input.podSuffix}`;
  // The marker is the bucket's, and the bucket is an attack surface: the pod it names is hostile too.
  // Raw bytes, as an intruder with the bucket would write them: a lone surrogate has no canonical JSON form.
  const marker = (v: unknown) =>
    bucket.objects.set(`wardensec/${INSTANCE}/runs/${dead}.started.json`, Buffer.from(JSON.stringify(v)));
  marker({
    v: 1,
    run_id: dead,
    instance_id: INSTANCE,
    started: new Date(ulidTimeMs(dead)).toISOString(),
    trigger: "scheduled",
    profile: "full",
    pod_name: pod,
  });
  const created = NOW - 5 * 3600_000;
  const job = (name: string, uid: string, failedAt: number, reason: string) => ({
    metadata: {
      name,
      uid,
      creationTimestamp: new Date(created).toISOString(),
      ownerReferences: [{ kind: "CronJob", name: "wardensec" }],
    },
    status: {
      startTime: new Date(created).toISOString(),
      conditions: [{ type: "Failed", status: "True", reason, lastTransitionTime: new Date(failedAt).toISOString() }],
    },
  });
  const jobs = [
    job(input.jobName, "0b9c1a52-6f0e-4c8e-9d2a-3b1f5e7a9c11", OLD + 60_000, "BackoffLimitExceeded"),
    job(input.startJob, UID, created + 30_000, "BackoffLimitExceeded"),
  ];
  const pods = [
    {
      metadata: { name: pod, ownerReferences: [{ kind: "Job", name: input.jobName }] },
      status: {
        reason: input.reason,
        conditions: [{ type: "DisruptionTarget", reason: input.disruption }],
        containerStatuses: [{ state: { terminated: { reason: "OOMKilled", exitCode: 137 } } }],
      },
    },
  ];
  const cluster: ClusterReadsLike = { jobs: () => Promise.resolve(jobs), pods: () => Promise.resolve(pods) };
  const out = await sweepDied({
    stores: [
      ["full", full],
      ["log", full.withProfile("log")],
    ],
    cluster,
    own: ulid(NOW, new Uint8Array(10).fill(1)),
    ownPod: null,
    now: NOW,
    deadline_ms: RUN_ACTIVE_DEADLINE_MS,
    log,
    foundId: () => ulid(NOW, new Uint8Array(10).fill(2)),
  });
  const objects = [...bucket.objects.entries()]
    .filter(([k]) => k.includes("died"))
    .map(([k, v]) => `${k}=${Buffer.from(v).toString("utf8")}`)
    .sort()
    .join("\n");
  return { records: out.won, lines: lines.map((l) => mask(JSON.parse(l))), objects };
}

type ClusterReadsLike = Parameters<typeof sweepDied>[0]["cluster"];

describe("the stopped-run sweep under hostile Jobs, pods and markers", () => {
  it("writes the clean run's records and log lines but for hashes, with no hostile byte in them", async () => {
    const clean = await sweepOf({
      jobName: "wardensec-29000001",
      podSuffix: "x1y2z",
      startJob: "wardensec-29000002",
      reason: "Evicted",
      disruption: "EvictionByEvictionAPI",
    });
    expect(clean.records).toHaveLength(2);
    for (let i = 0; i < 40; i += 1) {
      const rand = new Rand(9100 + i);
      // The marker's pod name is held to 253 characters by its schema; a longer one is a marker that does not parse,
      // which the sweep records as unreadable, and is not the same input.
      const planted = [hostileText(rand).slice(0, 200), hostileText(rand), hostileText(rand), hostileText(rand)];
      const hostile = await sweepOf({
        jobName: planted[0] as string,
        podSuffix: "x1y2z",
        // Two Jobs of one namespace never share a name.
        startJob: planted[1] === planted[0] ? `${planted[1]}-2` : (planted[1] as string),
        // A pod's status reasons are free text too; the kernel's OOMKilled outranks them, so the cause holds.
        reason: planted[2] as string,
        disruption: planted[3] as string,
      });
      expectNoHostileBytes(hostile.objects + hostile.lines.join("\n"), planted);
      expect(hostile.objects, `case ${i}`).toBe(clean.objects);
      expect(hostile.lines, `case ${i}`).toEqual(clean.lines);
    }
  });
});
