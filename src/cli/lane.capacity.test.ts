import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import YAML from "yaml";
import { A05 } from "../../tools/acts/a05.js";
import { ECS_DEFAULTED } from "../../tools/acts/defaulted.js";
import { buildCatalogue } from "../../tools/acts.js";
import type { DeleteEntry, QueueMessage, ReceiveOptions } from "../awslite/svc/sqs.js";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { laneCapacityTable } from "../footprint/prices.js";
import { FOOTPRINT_SIZES, type FootprintSize } from "../install/footprint-size.js";
import { type Clock, LANE, recorder, world } from "../lane/__fixtures__/worker.js";
import type { LaneQueueClient } from "../lane/drain.js";
import { type Ev, messageBody, ROLE, T0, USER, uuid } from "../lane/rules/__fixtures__/lane.js";
import { type LaneStore, type LaneWorkerDeps, runLane } from "../lane/run.js";
import { ExitCode } from "../model/exit.js";
import { HandleTable } from "../normalise/handles.js";
import { Answers } from "../setup/answers.js";
import { bindCatalogue, CatalogueFile } from "../setup/catalogue.js";
import { buildWholePlan, goSummaryLines, type PlanInput, type WholePlan, wholePlanLines } from "../setup/go.js";
import { catalogueFor } from "../setup/hosting-view.js";
import {
  compactLaneCapacityLine,
  formatLaneCapacityWarning,
  laneCapacitySummaryLines,
  plannedFootprintSize,
} from "../setup/lane-capacity.js";
import { laneMemoryCeilingBytes, makeLaneCommand } from "./lane.js";
import {
  CGROUP_V1_MEMORY_LIMIT,
  CGROUP_V2_MEMORY_MAX,
  LANE_FOOTPRINT_BUDGETS,
  LANE_MEMORY_FALLBACK_MIB,
  LANE_MEMORY_LIMIT_ENV,
  laneOldSpaceMib,
  laneRssCeilingMib,
  resolveLaneMemoryBudget,
} from "./lane-budget.js";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

type CfnValue = unknown;

function resolveCfn(value: CfnValue, size: FootprintSize): unknown {
  if (Array.isArray(value)) return value.map((v) => resolveCfn(v, size));
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    if ("Fn::If" in obj && Array.isArray(obj["Fn::If"])) {
      const [cond, whenTrue, whenFalse] = obj["Fn::If"] as [string, unknown, unknown];
      if (cond === "SmallFootprint") return resolveCfn(size === "small" ? whenTrue : whenFalse, size);
    }
    return Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, resolveCfn(v, size)]));
  }
  return value;
}

const BOUND_CATALOGUE = (() => {
  const file = CatalogueFile.parse(JSON.parse(JSON.stringify(buildCatalogue({ release: "v0.0.0-test" }))));
  const bound = bindCatalogue(file, { account: "123456789012", region: "us-east-1" });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  return bound.catalogue;
})();

function makePlanForSize(size: FootprintSize, hosting: "ecs" | "eks"): WholePlan {
  const catalogue = catalogueFor(BOUND_CATALOGUE, hosting, "route53-here", hosting === "eks", "us-east-1");
  const answers = Answers.parse({
    v: 2,
    region: "us-east-1",
    zone: "example.com",
    cluster: "demo-cluster",
    whereDnsLives: "route53-here",
    firstOperatorEmail: "owner@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
  });
  const input: PlanInput = {
    hosting,
    catalogue,
    answers,
    organizationId: "",
    capabilitiesSha256: "a".repeat(64),
    account: "123456789012",
    region: "us-east-1",
    releaseSha256: "b".repeat(64),
    commitment: null,
    typed: size === "standard" ? {} : { FootprintSize: size },
    performed: {},
    performedDerived: {},
  };
  return buildWholePlan(input);
}

describe("lane memory budget resolution", () => {
  it("derives RSS ceiling (85%) and old-space (70%) from cgroup v2, cgroup v1, env, or 512 MiB fallback", () => {
    // cgroup v2 at 1024 MiB (standard Fargate/EKS task)
    const v2 = resolveLaneMemoryBudget({
      env: {},
      readFile: (path) => (path === CGROUP_V2_MEMORY_MAX ? `${1024 * 1_048_576}\n` : null),
    });
    expect(v2).toMatchObject({
      limitMib: 1024,
      rssCeilingMib: 870,
      oldSpaceMib: 704,
      source: "cgroup",
    });
    expect(v2.rssCeilingMib).toBeGreaterThan(448);

    // cgroup v1 at 512 MiB when v2 is absent or "max"
    const v1 = resolveLaneMemoryBudget({
      env: {},
      readFile: (path) =>
        path === CGROUP_V2_MEMORY_MAX ? "max\n" : path === CGROUP_V1_MEMORY_LIMIT ? `${512 * 1_048_576}\n` : null,
    });
    expect(v1).toMatchObject({
      limitMib: 512,
      rssCeilingMib: 435,
      oldSpaceMib: 352,
      source: "cgroup",
    });

    // Unbounded cgroup v1 sentinel falls back to WARDEN_LANE_MEMORY_LIMIT_MIB
    const fromEnv = resolveLaneMemoryBudget({
      env: { [LANE_MEMORY_LIMIT_ENV]: "1024" },
      readFile: (path) => (path === CGROUP_V1_MEMORY_LIMIT ? "9223372036854771712\n" : null),
    });
    expect(fromEnv).toMatchObject({
      limitMib: 1024,
      rssCeilingMib: 870,
      oldSpaceMib: 704,
      source: "env",
    });

    // When both cgroup and env exist, the tighter limit wins
    const tighter = resolveLaneMemoryBudget({
      env: { [LANE_MEMORY_LIMIT_ENV]: "1024" },
      readFile: (path) => (path === CGROUP_V2_MEMORY_MAX ? `${512 * 1_048_576}\n` : null),
    });
    expect(tighter).toMatchObject({
      limitMib: 512,
      rssCeilingMib: 435,
      source: "cgroup_and_env",
    });

    // Missing/invalid inputs fall back safely to 512 MiB
    const fallback = resolveLaneMemoryBudget({
      env: { [LANE_MEMORY_LIMIT_ENV]: "not-a-number" },
      readFile: () => null,
    });
    expect(fallback).toMatchObject({
      limitMib: LANE_MEMORY_FALLBACK_MIB,
      rssCeilingMib: laneRssCeilingMib(LANE_MEMORY_FALLBACK_MIB),
      oldSpaceMib: laneOldSpaceMib(LANE_MEMORY_FALLBACK_MIB),
      source: "fallback",
    });

    // Safe floor/ceiling clamping
    expect(resolveLaneMemoryBudget(64).limitMib).toBe(256);
    expect(resolveLaneMemoryBudget(100_000).limitMib).toBe(32_768);
  });

  it("wires laneMemoryCeilingBytes in src/cli/lane.ts to container/env memory instead of a hardcoded 448 MiB ceiling", () => {
    const standardBytes = laneMemoryCeilingBytes({ [LANE_MEMORY_LIMIT_ENV]: "1024" });
    const smallBytes = laneMemoryCeilingBytes({ [LANE_MEMORY_LIMIT_ENV]: "512" });
    expect(Math.round(standardBytes / 1_048_576)).toBe(LANE_FOOTPRINT_BUDGETS.standard.rssCeilingMib);
    expect(Math.round(smallBytes / 1_048_576)).toBe(LANE_FOOTPRINT_BUDGETS.small.rssCeilingMib);
    expect(standardBytes).toBeGreaterThan(448 * 1_048_576);
    expect(standardBytes).toBeGreaterThan(smallBytes);
  });

  it("exits non-zero (FAILED) on memory_ceiling, PARTIAL on lease_lost, and OK on clean stop", async () => {
    const runWithExit = async (exitReason: "stopped" | "memory_ceiling" | "lease_lost") => {
      const w = world({
        maxCycles: 1,
        memory: () => (exitReason === "memory_ceiling" ? 900 * 1_048_576 : 100 * 1_048_576),
        memoryCeilingBytes: 870 * 1_048_576,
      });
      if (exitReason === "lease_lost") {
        const origAcquire = w.lease.tryAcquire.bind(w.lease);
        w.lease.tryAcquire = async () => {
          const ok = await origAcquire();
          await w.lease.release();
          return ok;
        };
      }
      const cmd = makeLaneCommand({
        build: async () => w.d,
      });
      const res = await cmd({
        config: {} as never,
        env: { [LANE_MEMORY_LIMIT_ENV]: "1024" },
        log: w.d.log as never,
      } as never);
      return res;
    };

    expect(await runWithExit("stopped")).toEqual({ kind: "exit", code: ExitCode.OK });
    expect(await runWithExit("memory_ceiling")).toEqual({ kind: "exit", code: ExitCode.FAILED });
    expect(await runWithExit("lease_lost")).toEqual({ kind: "exit", code: ExitCode.PARTIAL });
  });
});

describe("template, chart, runtime, and published capacity parity", () => {
  it("keeps wardensec-ecs.yaml, charts/wardensec/templates/lane.yaml, and lane-budget.ts in exact agreement for small and standard", () => {
    const ecsRaw = readFileSync(resolve(REPO_ROOT, "infra/cloudformation/wardensec-ecs.yaml"), "utf8");
    const ecs = YAML.parse(ecsRaw, { logLevel: "silent" }) as {
      Resources: { LaneTaskDefinition: { Properties: Record<string, unknown> } };
    };
    const laneProps = ecs.Resources.LaneTaskDefinition.Properties;
    const chart = readChart(resolve(REPO_ROOT, "charts/wardensec"));

    // small and standard MUST be distinct for the event lane
    expect(LANE_FOOTPRINT_BUDGETS.standard.memoryMib).toBeGreaterThan(LANE_FOOTPRINT_BUDGETS.small.memoryMib);
    expect(LANE_FOOTPRINT_BUDGETS.standard.oldSpaceMib).toBeGreaterThan(LANE_FOOTPRINT_BUDGETS.small.oldSpaceMib);
    expect(LANE_FOOTPRINT_BUDGETS.standard.rssCeilingMib).toBeGreaterThan(LANE_FOOTPRINT_BUDGETS.small.rssCeilingMib);
    expect(LANE_FOOTPRINT_BUDGETS.standard.ratedEventsPerSec).toBeGreaterThan(
      LANE_FOOTPRINT_BUDGETS.small.ratedEventsPerSec,
    );
    expect(LANE_FOOTPRINT_BUDGETS.standard.fargateCpu).toBeGreaterThan(LANE_FOOTPRINT_BUDGETS.small.fargateCpu);

    for (const size of FOOTPRINT_SIZES) {
      const budget = LANE_FOOTPRINT_BUDGETS[size];

      // 1. ECS template (wardensec-ecs.yaml)
      const resolvedEcs = resolveCfn(laneProps, size) as {
        Cpu: string;
        Memory: string;
        ContainerDefinitions: {
          Name: string;
          Command: string[];
          Environment: { Name: string; Value: string }[];
          ReadonlyRootFilesystem: boolean;
          User: string;
          LinuxParameters: { Capabilities: { Drop: string[] } };
        }[];
      };
      expect(Number(resolvedEcs.Cpu), `ECS Cpu for ${size}`).toBe(budget.fargateCpu);
      expect(Number(resolvedEcs.Memory), `ECS Memory for ${size}`).toBe(budget.memoryMib);
      const ecsLane = resolvedEcs.ContainerDefinitions.find((c) => c.Name === "container");
      expect(ecsLane).toBeDefined();
      expect(ecsLane?.Command).toContain(`--max-old-space-size=${budget.oldSpaceMib}`);
      expect(ecsLane?.Command).toContain("--permission");
      expect(ecsLane?.Command).toContain("--disallow-code-generation-from-strings");
      expect(ecsLane?.Command).toContain("--use-env-proxy");
      expect(ecsLane?.ReadonlyRootFilesystem).toBe(true);
      expect(ecsLane?.User).toBe("65532:65532");
      expect(ecsLane?.LinuxParameters.Capabilities.Drop).toEqual(["ALL"]);
      const ecsLimitEnv = ecsLane?.Environment.find((e) => e.Name === LANE_MEMORY_LIMIT_ENV)?.Value;
      expect(ecsLimitEnv, `ECS ${LANE_MEMORY_LIMIT_ENV} for ${size}`).toBe(String(budget.memoryMib));

      // 2. Helm chart (charts/wardensec/templates/lane.yaml)
      const values = structuredClone(chartValues(chart)) as Record<string, Record<string, unknown>>;
      values.footprint = { size };
      const docs = renderChart(chart, values).objects as {
        kind: string;
        metadata?: { name?: string };
        spec: unknown;
      }[];
      const laneDeploy = docs.find(
        (d) => d.kind === "Deployment" && (d.metadata as { name?: string })?.name === "wardensec-lane",
      ) as {
        spec: {
          template: {
            spec: {
              containers: {
                name: string;
                args: string[];
                env: { name: string; value?: string }[];
                resources: {
                  requests: { cpu: string; memory: string };
                  limits: { cpu: string; memory: string };
                };
              }[];
            };
          };
        };
      };
      expect(laneDeploy).toBeDefined();
      const chartLane = laneDeploy.spec.template.spec.containers.find((c) => c.name === "container");
      expect(chartLane).toBeDefined();
      expect(chartLane?.args).toContain(`--max-old-space-size=${budget.oldSpaceMib}`);
      expect(chartLane?.args).toContain("--permission");
      expect(chartLane?.args).toContain("--disallow-code-generation-from-strings");
      expect(chartLane?.args).toContain("--use-env-proxy");
      const expectedK8sMemory =
        budget.memoryMib % 1024 === 0 ? `${budget.memoryMib / 1024}Gi` : `${budget.memoryMib}Mi`;
      expect(chartLane?.resources.requests.memory).toBe(expectedK8sMemory);
      expect(chartLane?.resources.limits.memory).toBe(expectedK8sMemory);
      expect(chartLane?.resources.requests.cpu).toBe(budget.cpuRequest);
      expect(chartLane?.resources.limits.cpu).toBe(budget.cpuLimit);
      const chartLimitEnv = chartLane?.env.find((e) => e.name === LANE_MEMORY_LIMIT_ENV)?.value;
      expect(chartLimitEnv, `Chart ${LANE_MEMORY_LIMIT_ENV} for ${size}`).toBe(String(budget.memoryMib));

      // Verify every rendered object uses Kubernetes-canonical binary quantities so kube-apiserver dry-run/apply
      // never rewrites e.g. 1024Mi -> 1Gi and triggers GATE_KUBE_UNDECLARED.
      const checkCanonicalQuantity = (q: unknown, where: string): void => {
        if (typeof q !== "string") return;
        const m = /^([1-9][0-9]*)Mi$/.exec(q);
        if (m !== null) {
          expect(
            Number(m[1]) % 1024,
            `${where}: "${q}" is canonicalized to "${Number(m[1]) / 1024}Gi" by kube-apiserver`,
          ).not.toBe(0);
        }
      };
      for (const doc of docs) {
        const spec = doc.spec as Record<string, unknown> | undefined;
        const hard = spec?.hard as Record<string, unknown> | undefined;
        if (hard !== undefined) checkCanonicalQuantity(hard["limits.memory"], `${size} ${doc.kind} limits.memory`);
        const tpl = (spec?.template ?? (spec?.jobTemplate as Record<string, unknown> | undefined)?.spec) as
          | Record<string, unknown>
          | undefined;
        const podSpec = (tpl?.template ? (tpl.template as Record<string, unknown>).spec : tpl?.spec) as
          | {
              containers?: {
                name?: string;
                resources?: { requests?: Record<string, unknown>; limits?: Record<string, unknown> };
              }[];
            }
          | undefined;
        for (const c of podSpec?.containers ?? []) {
          checkCanonicalQuantity(
            c.resources?.requests?.memory,
            `${size} ${doc.metadata?.name ?? doc.kind} ${c.name} requests.memory`,
          );
          checkCanonicalQuantity(
            c.resources?.limits?.memory,
            `${size} ${doc.metadata?.name ?? doc.kind} ${c.name} limits.memory`,
          );
          checkCanonicalQuantity(
            c.resources?.requests?.["ephemeral-storage"],
            `${size} ${doc.metadata?.name ?? doc.kind} ${c.name} requests.ephemeral-storage`,
          );
          checkCanonicalQuantity(
            c.resources?.limits?.["ephemeral-storage"],
            `${size} ${doc.metadata?.name ?? doc.kind} ${c.name} limits.ephemeral-storage`,
          );
        }
      }

      // 3. Runtime resolver agrees with both template and chart
      const runtime = resolveLaneMemoryBudget({
        env: { [LANE_MEMORY_LIMIT_ENV]: ecsLimitEnv },
        readFile: () => null,
      });
      expect(runtime.limitMib).toBe(budget.memoryMib);
      expect(runtime.oldSpaceMib).toBe(budget.oldSpaceMib);
      expect(runtime.rssCeilingMib).toBe(budget.rssCeilingMib);
    }
  });

  it("publishes the same sustained events/s per FootprintSize across footprint prices, setup plans, and act cards, and warns when observed rate exceeds chosen size", () => {
    const capacityRows = laneCapacityTable();
    for (const size of FOOTPRINT_SIZES) {
      const budget = LANE_FOOTPRINT_BUDGETS[size];
      const priceRow = capacityRows.find((r) => r.size === size);
      expect(priceRow).toEqual({
        size,
        memoryMib: budget.memoryMib,
        oldSpaceMib: budget.oldSpaceMib,
        rssCeilingMib: budget.rssCeilingMib,
        ratedEventsPerSec: budget.ratedEventsPerSec,
      });

      // Act cards carry the same shared numbers
      expect(ECS_DEFAULTED.FootprintSize).toContain(`${budget.memoryMib} MiB`);
      expect(ECS_DEFAULTED.FootprintSize).toContain(`${budget.ratedEventsPerSec} events/s`);
      expect(A05.stack?.defaulted?.FootprintSize).toContain(`${budget.memoryMib} MiB`);
      expect(A05.stack?.defaulted?.FootprintSize).toContain(`${budget.ratedEventsPerSec} events/s`);

      // Setup plan summary & whole plan lines carry the chosen size's sustained rate
      const ecsPlan = makePlanForSize(size, "ecs");
      expect(plannedFootprintSize(ecsPlan)).toBe(size);
      const summary = goSummaryLines(ecsPlan).join(" ");
      const full = wholePlanLines(ecsPlan).join(" ");
      expect(summary).toContain(`${budget.ratedEventsPerSec} events/s`);
      expect(full).toContain(`${budget.ratedEventsPerSec} events/s`);
      expect(compactLaneCapacityLine(size)).toContain(`${budget.ratedEventsPerSec} ev/s`);
    }

    // Rate warning when measured write rate (59 events/s) exceeds small (30 events/s)
    const smallPlan = makePlanForSize("small", "ecs");
    const warned = goSummaryLines(smallPlan, { laneWriteRatePerSec: 59 }).join(" ");
    expect(warned).toContain("59 events/s");
    expect(warned).toContain("30 events/s");
    expect(warned).toContain("FootprintSize=standard");
    expect(warned).toContain("100 events/s");

    // No warning when standard covers 59 events/s
    expect(formatLaneCapacityWarning("standard", 59)).toBeNull();
    expect(laneCapacitySummaryLines("standard", 59)).toHaveLength(1);
    expect(laneCapacitySummaryLines("small", 59)).toHaveLength(2);
  });
});

// Realistic rotating CloudTrail shapes mirroring sustained production write/read volume.
const REALISTIC_EVENTS: readonly {
  readonly source: string;
  readonly name: string;
  readonly rp: Record<string, unknown>;
}[] = [
  {
    source: "s3.amazonaws.com",
    name: "PutObject",
    rp: { bucketName: "prod-telemetry-bucket", key: "logs/2026/12/06/part-0001.json.gz" },
  },
  {
    source: "kms.amazonaws.com",
    name: "GenerateDataKey",
    rp: { keyId: "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", keySpec: "AES_256" },
  },
  {
    source: "sts.amazonaws.com",
    name: "AssumeRole",
    rp: { roleArn: "arn:aws:iam::111122223333:role/app-worker-role", roleSessionName: "worker-session" },
  },
  {
    source: "dynamodb.amazonaws.com",
    name: "UpdateItem",
    rp: { tableName: "sessions-table", key: { pk: { S: "sess#001" } } },
  },
  {
    source: "ec2.amazonaws.com",
    name: "DescribeInstances",
    rp: { maxResults: 50 },
  },
  {
    source: "logs.amazonaws.com",
    name: "CreateLogStream",
    rp: { logGroupName: "/aws/ecs/app-service", logStreamName: "ecs/app/0123456789abcdef" },
  },
  {
    source: "lambda.amazonaws.com",
    name: "Invoke",
    rp: { functionName: "ingest-processor", invocationType: "Event" },
  },
  {
    source: "secretsmanager.amazonaws.com",
    name: "GetSecretValue",
    rp: { secretId: "prod/database/readonly" },
  },
];

function makeRealisticEvent(seq: number, atMs: number): Ev {
  const shape = REALISTIC_EVENTS[seq % REALISTIC_EVENTS.length] as (typeof REALISTIC_EVENTS)[number];
  const actorIndex = seq % 64;
  return {
    source: shape.source,
    name: shape.name,
    who: actorIndex % 2 === 0 ? ROLE(`service-role-${actorIndex}`, `session-${actorIndex}`) : USER(`svc-${actorIndex}`),
    rp: shape.rp,
    at: atMs,
    id: uuid(10_000 + seq),
  };
}

/**
 * Remote-S3-like mock store for soak tests: persists receipts/windows in full, verifies write-once semantics,
 * and drops immutable event/obligation payloads from in-process RAM after write so process.memoryUsage().rss
 * reflects the lane worker's own working set rather than a mock S3 bucket growing in the same Node heap.
 */
function soakStore(): { store: LaneStore; stats: { eventObjects: number; receipts: number; windows: number } } {
  const retained = new Map<string, Uint8Array>();
  const stats = { eventObjects: 0, receipts: 0, windows: 0 };
  let lastWindowKey: string | null = null;
  const store: LaneStore = {
    putIfAbsent(key, body) {
      if (key.startsWith("events/")) {
        stats.eventObjects++;
        return Promise.resolve({ ok: true });
      }
      if (key.startsWith("lane/obligations/") || key.startsWith("lane/receipts/event-work/")) {
        return Promise.resolve({ ok: true });
      }
      if (key.startsWith("lane/window/")) {
        if (lastWindowKey !== null && lastWindowKey !== key) retained.delete(lastWindowKey);
        lastWindowKey = key;
        retained.set(key, body);
        stats.windows++;
        return Promise.resolve({ ok: true });
      }
      if (key.startsWith("lane/receipts/")) {
        stats.receipts++;
        return Promise.resolve({ ok: true });
      }
      if (retained.has(key)) return Promise.resolve({ ok: false, reason: "exists" });
      retained.set(key, body);
      return Promise.resolve({ ok: true });
    },
    get(key) {
      return Promise.resolve(retained.get(key) ?? null);
    },
  };
  return { store, stats };
}

/** O(1) cursor-backed queue for high-volume soak tests (avoids O(N^2) Array.splice shifting in unit fixtures). */
class FastQueue implements LaneQueueClient {
  private readonly queues = new Map<string, { items: QueueMessage[]; head: number }>();
  private seq = 0;

  constructor(private readonly clock: Clock) {}

  send(url: string, body: string): void {
    this.seq++;
    let bucket = this.queues.get(url);
    if (bucket === undefined) {
      bucket = { items: [], head: 0 };
      this.queues.set(url, bucket);
    }
    bucket.items.push({
      messageId: `m-${this.seq}`,
      receiptHandle: `rh-${this.seq}`,
      body,
      md5OfBody: "",
      attributes: { SentTimestamp: String(this.clock.now) },
    });
  }

  async receiveMessage(url: string, o: ReceiveOptions = {}): Promise<readonly QueueMessage[]> {
    const start = this.clock.now;
    await Promise.resolve();
    const bucket = this.queues.get(url);
    const max = o.maxNumberOfMessages ?? 1;
    const out: QueueMessage[] = [];
    if (bucket !== undefined && bucket.head < bucket.items.length) {
      const end = Math.min(bucket.items.length, bucket.head + max);
      for (let i = bucket.head; i < end; i++) {
        const m = bucket.items[i] as QueueMessage;
        out.push({
          ...m,
          attributes: {
            ...m.attributes,
            ApproximateFirstReceiveTimestamp: m.attributes.ApproximateFirstReceiveTimestamp ?? String(this.clock.now),
            ApproximateReceiveCount: "1",
          },
        });
      }
      bucket.head = end;
      if (bucket.head >= bucket.items.length) {
        bucket.items = [];
        bucket.head = 0;
      }
    }
    if (out.length === 0) this.clock.advance(Math.max(0, start + (o.waitTimeSeconds ?? 0) * 1000 - this.clock.now));
    return out;
  }

  deleteMessageBatch(_url: string, entries: readonly DeleteEntry[]) {
    return Promise.resolve({ deleted: entries.map((e) => e.id), failed: [] });
  }
}

describe("sustained lane load and memory retention", () => {
  it("sustains 3,520 realistic events per 60s cycle (~59 events/s) across a 24-cycle soak with 0 self-stops and bounded RSS", async () => {
    const EVENTS_PER_CYCLE = 3_520;
    const CYCLES = 24;
    const budget = resolveLaneMemoryBudget({
      env: { [LANE_MEMORY_LIMIT_ENV]: String(LANE_FOOTPRINT_BUDGETS.standard.memoryMib) },
      readFile: () => null,
    });
    expect(budget.rssCeilingMib).toBe(LANE_FOOTPRINT_BUDGETS.standard.rssCeilingMib);

    const { store, stats } = soakStore();
    const baselineRss = process.memoryUsage().rss;
    const workerRssBytes = () => Math.max(0, process.memoryUsage().rss - baselineRss) + 90 * 1_048_576;
    const rssPerCycleMib: number[] = [];
    let seq = 0;
    let handles = new HandleTable();
    let fastQueue: FastQueue;

    const w = world({
      store,
      memory: workerRssBytes,
      memoryCeilingBytes: budget.rssCeilingBytes,
      maxCycles: CYCLES,
      beforeCycle: () => {
        // Mirror production per-cycle handle reset and feed one 60-second cycle's 3,520 events (~58.7 events/s).
        handles = new HandleTable();
        const cycleStart = w.clock.now;
        for (let i = 0; i < EVENTS_PER_CYCLE; i++) {
          const eventMs = cycleStart + Math.floor((i * 60_000) / EVENTS_PER_CYCLE);
          fastQueue.send(LANE, messageBody(makeRealisticEvent(seq++, eventMs)));
        }
        rssPerCycleMib.push(Math.round(workerRssBytes() / 1_048_576));
        return Promise.resolve();
      },
    });
    fastQueue = new FastQueue(w.clock);
    const baseEvents = w.d.handOff.events();
    const deps: LaneWorkerDeps = {
      ...w.d,
      sqs: fastQueue,
      handOff: {
        ...w.d.handOff,
        events: () => ({ ...baseEvents, handles }),
      },
    };

    const out = await runLane(deps);
    rssPerCycleMib.push(Math.round(workerRssBytes() / 1_048_576));

    expect(out.exit).toBe("stopped");
    expect(out.cycles).toBe(CYCLES);
    expect(w.lines.filter((l) => l.event === "lane.memory.ceiling")).toHaveLength(0);
    expect(w.lines.find((l) => l.event === "lane.started")?.f).toMatchObject({
      ceiling_mib: LANE_FOOTPRINT_BUDGETS.standard.rssCeilingMib,
    });

    const finished = w.lines.filter((l) => l.event === "lane.cycle.finished");
    expect(finished).toHaveLength(CYCLES);
    const totalPersisted = finished.reduce((sum, l) => sum + Number((l.f as { persisted?: number }).persisted ?? 0), 0);
    expect(totalPersisted).toBe(EVENTS_PER_CYCLE * CYCLES);
    expect(stats.receipts).toBe(CYCLES);
    expect(stats.windows).toBe(CYCLES);

    // Peak RSS stays well below the standard 870 MiB ceiling and retained window stays compact across all 24 cycles.
    const peakRssMib = Math.max(...rssPerCycleMib);
    expect(peakRssMib).toBeLessThan(budget.rssCeilingMib);
    expect(LANE_FOOTPRINT_BUDGETS.standard.ratedEventsPerSec).toBeGreaterThanOrEqual(60);
    expect(handles.size).toBe(0);
  }, 120_000);

  it("handles a 20,000-event spike cycle and sheds cleanly under soft memory pressure without triggering a ceiling self-stop", async () => {
    const budget = resolveLaneMemoryBudget({
      env: { [LANE_MEMORY_LIMIT_ENV]: String(LANE_FOOTPRINT_BUDGETS.standard.memoryMib) },
      readFile: () => null,
    });
    const { store } = soakStore();
    let seq = 0;
    let spikeQueue: FastQueue;

    // 1. Complete 20,000-event single cycle cleanly
    const spikeBaselineRss = process.memoryUsage().rss;
    const spike = world({
      store,
      memory: () => Math.max(0, process.memoryUsage().rss - spikeBaselineRss) + 90 * 1_048_576,
      memoryCeilingBytes: budget.rssCeilingBytes,
      maxCycles: 1,
      beforeCycle: () => {
        for (let i = 0; i < 20_000; i++) {
          spikeQueue.send(LANE, messageBody(makeRealisticEvent(seq++, T0 + (i % 60_000))));
        }
        return Promise.resolve();
      },
    });
    spikeQueue = new FastQueue(spike.clock);
    const spikeOut = await runLane({ ...spike.d, sqs: spikeQueue });
    expect(spikeOut.exit).toBe("stopped");
    expect(spikeOut.cycles).toBe(1);
    expect(spike.lines.filter((l) => l.event === "lane.memory.ceiling")).toHaveLength(0);
    expect(
      (spike.lines.find((l) => l.event === "lane.cycle.finished")?.f as { persisted?: number } | undefined)?.persisted,
    ).toBe(20_000);

    // 2. Soft memory pressure (88% of ceiling = ~766 MiB, below 870 MiB hard ceiling) ends the receive loop early
    //    after processing batches without triggering a memory_ceiling self-stop.
    let syntheticRss = Math.floor(budget.rssCeilingBytes * 0.88);
    const { log, lines } = recorder();
    let pressureQueue: FastQueue;
    const pressured = world({
      store: soakStore().store,
      memory: () => syntheticRss,
      memoryCeilingBytes: budget.rssCeilingBytes,
      maxCycles: 1,
      log,
      beforeCycle: () => {
        for (let i = 0; i < 120; i++) {
          pressureQueue.send(LANE, messageBody(makeRealisticEvent(seq++, T0 + i * 100)));
        }
        return Promise.resolve();
      },
    });
    pressureQueue = new FastQueue(pressured.clock);
    const pressuredOut = await runLane({ ...pressured.d, sqs: pressureQueue });
    expect(pressuredOut.exit).toBe("stopped");
    expect(lines.filter((l) => l.event === "lane.memory.ceiling")).toHaveLength(0);
    const fin = lines.find((l) => l.event === "lane.cycle.finished")?.f as { persisted?: number } | undefined;
    // Processed at least one round of batches, then stopped early before draining all 120 events.
    expect(Number(fin?.persisted)).toBeGreaterThan(0);
    expect(Number(fin?.persisted)).toBeLessThan(120);
    syntheticRss = 100 * 1_048_576;
    expect(syntheticRss).toBeLessThan(budget.rssCeilingBytes);
  }, 120_000);
});
