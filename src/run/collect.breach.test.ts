import { gunzipSync, gzipSync } from "node:zlib";
import { DescribeAddressesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { ECSClient } from "@aws-sdk/client-ecs";
import { KMSClient, ListAliasesCommand, ListKeysCommand } from "@aws-sdk/client-kms";
import { S3Client } from "@aws-sdk/client-s3";
import { AssumeRoleCommand } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { ClientFactory, RETRY } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import { RateLimits } from "../aws/ratelimit.js";
import { AwsError } from "../awslite/http.js";
import { footprintText } from "../cli/footprint-view.js";
import { renderRun, showJson } from "../cli/show.js";
import * as cloudtrailPosture from "../collectors/aws/cloudtrail-posture.js";
import * as dataservices from "../collectors/aws/dataservices.js";
import * as ec2 from "../collectors/aws/ec2.js";
import * as eks from "../collectors/aws/eks.js";
import * as eksAudit from "../collectors/aws/eks-audit.js";
import * as orgs from "../collectors/aws/orgs.js";
import * as rds from "../collectors/aws/rds.js";
import * as s3 from "../collectors/aws/s3.js";
import { scanLimits } from "../collectors/budget.js";
import type { K8sResponse } from "../collectors/k8s/client.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { footprintSections } from "../console/pages/footprint.js";
import { createObsLogger } from "../log.js";
import type { ClusterRef, CollectorReceipt, Coverage } from "../model/index.js";
import { RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { createRequestHandler } from "../net/http.js";
import { seededRng } from "../normalise/__fixtures__/ctx.js";
import { HandleTable, withRekey } from "../normalise/handles.js";
import * as died from "../obs/died.js";
import { dashboardLinks } from "../render/__fixtures__/dashboard.js";
import { coverageInput } from "../render/__fixtures__/digest.js";
import { messageText } from "../render/blocks.js";
import { coverageCounts } from "../render/layouts.js";
import { deadmanAlarmName } from "../selfcheck/deadman.js";
import { BUCKET, INSTANCE, ledgerFor, manifestFor, RUN_A, RUN_B, silentLog } from "../state/__fixtures__/fakes.js";
import { objectsListBytes, sealRun } from "../state/rc.js";
import { RunWrites } from "../state/run-writes.js";
import { type ListedObject, StateStore } from "../state/s3.js";
import { VERSION } from "../version.js";
import {
  AUTO_ESTATE_CONFIG_YAML,
  CLUSTER,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HOME_REGION,
  HUB,
  HUB_ROLE_ARN,
  installAwsMocks,
  makeOfflineEstate,
  type RunClock,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { readMeasureAsks } from "./analyse.js";
import { Deadline, DeadlineExceeded, stepBudgets, underDeadline } from "./budgets.js";
import { absentReadReceipt, collectK8sStage, failedReadReceipt, scopeKeyOf, transportFor } from "./collect.js";
import { closeCollection, compositionOf } from "./composition.js";
import { buildDashboardInput } from "./digest.js";
import { footprintOwners } from "./footprint-owners.js";
import { footprintAfter, runFootprint } from "./footprint-step.js";
import { evaluateGate } from "./gate.js";
import { emptyArtifacts, type RunContext, runLifecycle, type StepContext, ulid } from "./lifecycle.js";
import * as s3Path from "./s3-path-check.js";
import { SCAN_READ_REGISTRY, type ScanReadId } from "./scan-read.js";
import { defaultSchedule } from "./schedule.js";
import { scheduledReadsAfter } from "./scheduled-reads.js";
import type { ScopeCell, ScopePlan } from "./scope.js";
import { buildStages, coverageOf, type StageDeps } from "./stages.js";
import { deadmanReadsAfter } from "./steps/collect_aws.js";
import { readHeld } from "./steps/rules.js";
import { readScanChain } from "./steps/scope.js";
import * as vulnSources from "./vuln-sources.js";

// the collect_aws step deadline fires while a cell is still in flight. The stage never returns, so
// whatever it had not already recorded is lost — every finished cell's receipt must be on the artifacts by then.
// The wall's note is the stage's own: a grace return that abandoned planned cells is STEP_COLLECT_AWS_BREACHED,
// and only a return with every planned cell receipted and the tail late is STEP_COLLECT_AWS_OVERRAN.

const OTHER_REGION = "us-west-2";
const REGIONS = [HOME_REGION, OTHER_REGION];
const WALL_MS = 1500;
const GRACE_MS = 200;
const TIMEOUT_MS = 30_000;

// The wall timer is real; the collectors pace themselves on the virtual clock against `remaining`, which must stay
// generous so no cell halts on its own budget before the timer fires. two families (alert_cut, alarm_path) took the
// events reader's virtual lookups past 60 s, so the grant is 120 s.
class BreachDeadline extends Deadline {
  override remaining(): number {
    return 120_000;
  }
}

function cell(collector: ScopeCell["collector"], region: string): ScopeCell {
  return { collector, account: HUB, region, session: "hub" };
}

// The hung cell is last in the first wave, so every other first-wave cell is granted its slot before it whatever
// the region concurrency; the second wave (s3, cloudtrail-events) waits on the first and never starts.
function plan(runId: string): ScopePlan {
  return {
    run_id: runId,
    hub_account: HUB,
    home_region: HOME_REGION,
    org: {
      configured: "none",
      mode: "none",
      org_id: null,
      management_account: null,
      accounts: null,
      api_calls: 0,
      errors: [],
      issues: [],
    },
    accounts: [{ account: HUB, session: "hub", status: "OK", in_org: false, regions: REGIONS, provisional: false }],
    regions_by_account: { [HUB]: REGIONS },
    clusters: [],
    resident: null,
    watched: [],
    cells: [
      cell("iam", "global"),
      cell("cloudtrail-posture", HOME_REGION),
      cell("ec2", HOME_REGION),
      cell("ec2", OTHER_REGION),
      cell("guardduty", HOME_REGION),
      cell("kms", HOME_REGION),
      cell("kms", OTHER_REGION),
      cell("s3", HOME_REGION),
      cell("cloudtrail-events", HOME_REGION),
    ],
    receipts: [],
    controls: [],
    issues: [],
    provisional: false,
    api_calls: 0,
    used_regions: [...REGIONS],
    known_places: { regions: [], clusters: [] },
  };
}

// One step of the composed run under a real wall timer: the estate, its mocks, a step context and the artifacts a
// stage expects after the self-check.
async function stepHarness(
  step: "collect_aws" | "collect_k8s",
  wallMs: number,
  plan: (runId: string) => ScopePlan,
  extra: (estate: ReturnType<typeof makeOfflineEstate>) => Partial<StageDeps> = () => ({}),
) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: AUTO_ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const deadline = new BreachDeadline(step, wallMs, estate.clock);
  const log = createObsLogger({ level: "silent" });
  const run_id = ulid(estate.clock.now());
  const limits = new RateLimits(
    {
      api_calls_per_account: scanLimits(config).api_calls_per_account,
      region_concurrency: scanLimits(config).region_concurrency,
    },
    estate.clock,
  );
  const clients = new ClientFactory({
    runId: run_id,
    env: ENV,
    requestHandler: createRequestHandler(ENV),
    limits,
    log,
  });
  const broker = new CredentialBroker({
    runId: run_id,
    partition: config.config.partition,
    stsRegion: HOME_REGION,
    spokeRoleName: config.config.spoke_role_name,
    clients,
    log,
    clock: estate.clock,
    env: ENV,
  });
  await broker.hub();
  const run: RunContext = {
    run_id,
    instance_id: config.config.instance_id,
    started: estate.clock.iso(),
    version: VERSION,
    config,
    home_region: HOME_REGION,
    salt: new Uint8Array(32).fill(1),
    canary_nonces: ["00", "01", "02", "03"],
    state_writes: new RunWrites(),
    env: ENV,
    clock: estate.clock,
    paths,
  };
  const budget = stepBudgets(scanLimits(config)).find((b) => b.name === step);
  if (budget === undefined) throw new Error(`no ${step} budget`);
  const ctx: StepContext = {
    run,
    budget,
    deadline,
    signal: deadline.signal,
    log,
    clients,
    broker,
    limits,
    state: "COMPLETE",
  };
  const a = emptyArtifacts();
  a.plan = plan(run_id);
  const { stages } = buildStages({ ...estate.deps(1), ...extra(estate) });
  await stages.selfcheck(ctx, a);
  const under = async () => {
    const outcome = await underDeadline(deadline, () => stages[step](ctx, a), GRACE_MS).then(
      (r) => ({ ok: true as const, ...r }),
      (e: unknown) => ({ ok: false as const, error: e }),
    );
    clients.destroy();
    return outcome;
  };
  return { estate, deadline, ctx, a, under };
}

async function collectUnderBreach(hang: (signal: AbortSignal, clock: RunClock) => Promise<unknown>, wallMs = WALL_MS) {
  const h = await stepHarness("collect_aws", wallMs, plan);
  // Re-stubbing the class replaces the estate's kms answers: the home region lists nothing, the other never answers.
  const kms = mockClient(KMSClient);
  kms.on(ListAliasesCommand).resolves({ Aliases: [], Truncated: false });
  kms
    .on(ListKeysCommand)
    .callsFake(async (_input: unknown, getClient: () => KMSClient) =>
      (await getClient().config.region()) === HOME_REGION
        ? { Keys: [], Truncated: false }
        : hang(h.deadline.signal, h.estate.clock),
    );
  const outcome = await h.under();
  return { a: h.a, ctx: h.ctx, outcome };
}

const RESIDENT: ClusterRef = {
  account: HUB,
  region: HOME_REGION,
  name: CLUSTER,
  resident: true,
  observation: "resident",
};
// A watched cluster in another region, planned before the home cluster's cell.
const WATCHED: ClusterRef = {
  account: HUB,
  region: OTHER_REGION,
  name: "reports",
  resident: false,
  observation: "aws",
};
const IN_PROCESS: ScopeCell = {
  collector: "k8s",
  account: HUB,
  region: HOME_REGION,
  cluster: CLUSTER,
  session: "hub",
  via: "in_process",
};
const FROM_BUNDLE: ScopeCell = {
  collector: "k8s",
  account: HUB,
  region: OTHER_REGION,
  cluster: WATCHED.name,
  session: "hub",
  via: "bundle",
};

function k8sPlan(runId: string): ScopePlan {
  return { ...plan(runId), clusters: [RESIDENT], resident: RESIDENT, cells: [IN_PROCESS] };
}

// the same plan with a bundle cell ahead of the home cluster's, which is the shape a promoted cluster
// produces. The stage must read this pod's own API server under this pod's own cluster name and region.
function k8sPlanWithBundle(runId: string): ScopePlan {
  return {
    ...plan(runId),
    clusters: [RESIDENT, WATCHED],
    resident: RESIDENT,
    watched: [WATCHED],
    cells: [FROM_BUNDLE, IN_PROCESS],
  };
}

// The pods list of the resident cluster answers as the test says (given the fixture's own answer to fall back
// on); every other path is the fixture cluster's.
async function collectK8sUnderWall(
  pods: (signal: AbortSignal | undefined, clock: RunClock, real: () => Promise<K8sResponse>) => Promise<K8sResponse>,
  wallMs: number,
  plan: (runId: string) => ScopePlan = k8sPlan,
) {
  const h = await stepHarness("collect_k8s", wallMs, plan);
  const transport = h.estate.transport;
  const real = transport.get.bind(transport);
  transport.get = (path, query, opts) =>
    path === "/api/v1/pods"
      ? pods(opts?.signal, h.estate.clock, () => real(path, query, opts))
      : real(path, query, opts);
  const outcome = await h.under();
  return { a: h.a, outcome };
}

function abortsWith(signal: AbortSignal | undefined): Promise<never> {
  return new Promise((_, reject) => {
    const abort = (): void => {
      const e = new Error("aborted");
      e.name = "AbortError";
      reject(e);
    };
    if (signal === undefined || signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
}

const key = (r: CollectorReceipt) => scopeKeyOf(r.collector, r.account, r.region ?? r.cluster ?? "global");

const FINISHED = [
  scopeKeyOf("iam", HUB, "global"),
  scopeKeyOf("cloudtrail-posture", HUB, HOME_REGION),
  scopeKeyOf("ec2", HUB, HOME_REGION),
  scopeKeyOf("ec2", HUB, OTHER_REGION),
  scopeKeyOf("guardduty", HUB, HOME_REGION),
  scopeKeyOf("kms", HUB, HOME_REGION),
];
const HUNG = scopeKeyOf("kms", HUB, OTHER_REGION);

it.each(["throw", "deadline"])("preserves the audit region when a cell fails by %s", async (fault) => {
  const h = await stepHarness("collect_aws", WALL_MS, (id) => ({
    ...plan(id),
    cells: [{ ...cell("eks-audit", OTHER_REGION), cluster: CLUSTER }],
  }));
  const read = vi.spyOn(eksAudit, "collectEksAudit");
  if (fault === "throw") read.mockRejectedValueOnce(new Error("cell read failed"));
  else read.mockImplementationOnce(() => new Promise(() => undefined));
  await h.under();
  expect(h.a.receipts.find((r) => r.collector === "eks-audit")).toMatchObject({
    cluster: CLUSTER,
    cluster_region: OTHER_REGION,
    status: "FAILED",
  });
});

describe("collectAwsStage under a breached step deadline", () => {
  it(
    "keeps every finished cell's receipt when one cell never returns and the step is abandoned",
    async () => {
      const { a, ctx, outcome } = await collectUnderBreach(() => new Promise(() => undefined));
      expect(outcome.ok).toBe(false);
      if (outcome.ok) throw new Error("unreachable");
      expect(outcome.error).toBeInstanceOf(DeadlineExceeded);

      const keys = a.receipts.map(key).sort();
      expect(keys).toEqual([...FINISHED, HUNG].sort());
      expect(a.receipts.filter((r) => key(r) !== HUNG).every((r) => r.status === "OK")).toBe(true);
      expect(a.receipts.find((r) => key(r) === HUNG)).toMatchObject({
        status: "FAILED",
        errors: [{ code: "StageDeadlineReached" }],
      });
      // The hung cell is still in flight, named for the log; the second wave never started. The PARTIAL and its
      // note are graded when the wall fires, not at a stage tail this run never reaches.
      expect([...compositionOf(a).inflight.keys()]).toEqual([HUNG]);
      expect(compositionOf(a).state).toBe("PARTIAL");
      expect(compositionOf(a).notes).toContain("COLLECT_PARTIAL");
      expect(keys.some((k) => k.startsWith("s3|") || k.startsWith("cloudtrail-events|"))).toBe(false);

      // The coverage header reads the receipts, not the step outcome: the finished cells count.
      const plan = a.plan;
      if (plan === undefined) throw new Error("plan missing");
      const cov = coverageOf(plan, a.receipts, a.controls);
      const counts = coverageCounts(cov, { table: {}, accounts: {}, packs: ["core"], detector_packs: ["core"] });
      expect(counts.collectors).toEqual([4, 7]);
      expect(counts.collectorNotes).toEqual([
        "absent: cloudtrail-events, s3",
        expect.stringContaining("StageDeadlineReached"),
      ]);
      expect(counts.accounts).toEqual([0, 1]);
      // With a planned collector absent everywhere no region counts OK.
      expect(counts.regions).toEqual([0, 2]);
      expect(ctx.deadline.breached).toBe(true);
    },
    TIMEOUT_MS,
  );

  it(
    "a cell that only returns once the signal aborts lands as a Timeout receipt beside the finished ones",
    async () => {
      const { a, outcome } = await collectUnderBreach((signal) => abortsWith(signal));
      // The wave completes inside the grace: the stage returns PARTIAL with the breach recorded.
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) throw new Error("unreachable");
      expect(outcome.breached).toBe(true);
      expect(outcome.value).toEqual({ state: "PARTIAL", note: "COLLECT_PARTIAL" });

      const byKey = new Map(a.receipts.map((r) => [key(r), r]));
      for (const k of FINISHED) expect(byKey.get(k)?.status, k).toBe("OK");
      expect(byKey.get(HUNG)).toMatchObject({ status: "FAILED", reason: "Timeout" });
      const c = compositionOf(a);
      expect(c.inflight.size).toBe(0);
      // The grace return is the abandonment path: the second wave was refused at the wall (two planned cells with
      // no receipt), so the stage's own wall note says the step's work is incomplete — never that it is whole.
      expect(c.unvisited).toBe(2);
      expect(byKey.has(scopeKeyOf("s3", HUB, HOME_REGION))).toBe(false);
      expect(byKey.has(scopeKeyOf("cloudtrail-events", HUB, HOME_REGION))).toBe(false);
      expect(c.notes).toEqual(expect.arrayContaining(["COLLECT_PARTIAL", "STEP_COLLECT_AWS_BREACHED"]));
      expect(c.notes).not.toContain("STEP_COLLECT_AWS_OVERRAN");
    },
    TIMEOUT_MS,
  );

  it(
    "a stage that receipted every planned cell and only finished past its wall is OVERRAN, not BREACHED",
    async () => {
      // The other region's ListKeys answers at once, but the run's clock says the wall passed while it did: no
      // cell was refused, none was in flight when a timer fired (none did), and the tail alone is late.
      const wall = 5_000;
      const { a, outcome } = await collectUnderBreach((_signal, clock) => {
        // One tick is enough: the events reader's own lookups already run the virtual clock past the wall, and a
        // larger jump would take the run past the 120 s the collectors are granted (BreachDeadline.remaining), which
        // the growing family catalogue now sits just under.
        clock.advance(1);
        return Promise.resolve({ Keys: [], Truncated: false });
      }, wall);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) throw new Error("unreachable");
      expect(outcome.breached).toBe(true);
      expect(outcome.value).toEqual({});
      const c = compositionOf(a);
      const plan = a.plan;
      if (plan === undefined) throw new Error("plan missing");
      // The hub stream attempt and dead-man reads each have their own receipt outside the planned cells.
      expect(a.receipts.map(key).sort()).toEqual(
        [
          ...plan.cells.map((x) => scopeKeyOf(x.collector, x.account, x.region ?? x.cluster ?? "global")),
          scopeKeyOf("selfcheck", HUB, HOME_REGION),
          scopeKeyOf("trail-stream", HUB, HOME_REGION),
        ].sort(),
      );
      expect(c.unvisited).toBe(0);
      expect(c.state).toBe("PARTIAL");
      expect(c.notes).toEqual(["STEP_COLLECT_AWS_OVERRAN"]);
    },
    TIMEOUT_MS,
  );
});

it.each([
  { failure: "denied", api: "access-analyzer:ListAnalyzers", cause: "AccessDeniedException" },
  { failure: "no session", api: "sts:AssumeRole", cause: "SessionUnavailable" },
])("records an AWS cell with $failure and keeps the next healthy cell", async ({ failure, api, cause }) => {
  const h = await stepHarness("collect_aws", 60_000, (id) => ({
    ...plan(id),
    cells: [cell("accessanalyzer", OTHER_REGION), cell("kms", HOME_REGION)],
  }));
  const actual = h.ctx.broker.scope.bind(h.ctx.broker);
  vi.spyOn(h.ctx.broker, "scope").mockImplementation((account, region) => {
    if (region !== OTHER_REGION) return actual(account, region);
    if (failure === "no session") return null;
    throw new AwsError("access-analyzer", "ListAnalyzers", "denied", 403, "AccessDeniedException", null);
  });
  const outcome = await h.under();
  expect(outcome).toMatchObject({ ok: true, value: { state: "PARTIAL" } });
  expect(h.a.receipts).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        collector: "accessanalyzer",
        region: OTHER_REGION,
        status: "FAILED",
        errors: [expect.objectContaining({ api, code: cause })],
      }),
      expect.objectContaining({ collector: "kms", region: HOME_REGION, status: "OK" }),
    ]),
  );
});

it("receipts an unavailable dead-man session while preserving the collector outcome", async () => {
  const h = await stepHarness("collect_aws", 60_000, plan);
  const receipt = h.a.receipts.length;
  vi.spyOn(h.ctx.broker, "scope").mockReturnValue(null);
  const next = vi.fn(async () => ({ note: "COLLECTOR_RESULT" }));
  try {
    const outcome = await deadmanReadsAfter(next, {})(h.ctx, h.a);
    expect(outcome).toEqual({ state: "PARTIAL", note: "COLLECTOR_RESULT" });
    expect(h.a.receipts.slice(receipt)).toMatchObject([
      {
        account: HUB,
        region: HOME_REGION,
        status: "FAILED",
        read_observations: [{ subject: "logs:DescribeMetricFilters", status: "unread", cause: "SessionUnavailable" }],
      },
    ]);
    expect(next).toHaveBeenCalledTimes(1);
  } finally {
    h.deadline.dispose();
    h.ctx.clients.destroy();
  }
});

describe("reads that answer after their wall", () => {
  const counts = (h: Awaited<ReturnType<typeof stepHarness>>) => {
    const c = compositionOf(h.a);
    return [h.a.evidence, h.a.events, h.a.receipts, c.evidence, c.events, c.rejected, c.eventScopes].map(
      (rows) => rows.length,
    );
  };
  const settle = () => new Promise((resolve) => setTimeout(resolve, 100));
  const gate = <T>() => {
    let resolve: (value: T) => void = () => undefined;
    const promise = new Promise<T>((r) => {
      resolve = r;
    });
    return { promise, resolve };
  };

  it(
    "an AWS list asks for no further page and adds nothing to what the later steps judge",
    async () => {
      const h = await stepHarness("collect_aws", WALL_MS, plan);
      const late = gate<unknown>();
      const kms = mockClient(KMSClient);
      kms.on(ListAliasesCommand).resolves({ Aliases: [], Truncated: false });
      kms.on(ListKeysCommand).callsFake(async (input: { Marker?: string }, getClient: () => KMSClient) => {
        if ((await getClient().config.region()) === HOME_REGION) return { Keys: [], Truncated: false };
        return input.Marker === undefined ? await late.promise : { Keys: [], Truncated: false };
      });
      expect((await h.under()).ok).toBe(false);
      await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
      const before = counts(h);
      expect(before[0]).toBeGreaterThan(0);
      const calls = kms.commandCalls(ListKeysCommand).length;
      late.resolve({ Keys: [{ KeyId: "k-late" }], Truncated: true, NextMarker: "m2" });
      await settle();
      expect(kms.commandCalls(ListKeysCommand)).toHaveLength(calls);
      expect(counts(h)).toEqual(before);
    },
    TIMEOUT_MS,
  );

  it(
    "a cluster list adds nothing to what the later steps judge",
    async () => {
      const h = await stepHarness("collect_k8s", WALL_MS, k8sPlan);
      const late = gate<void>();
      const transport = h.estate.transport;
      const real = transport.get.bind(transport);
      // Deaf to its signal, as a request already answered on the wire is.
      transport.get = async (path, query, opts) => {
        if (path === "/api/v1/pods") await late.promise;
        return real(path, query, path === "/api/v1/pods" ? {} : opts);
      };
      expect((await h.under()).ok).toBe(false);
      await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
      const before = counts(h);
      expect(before[0]).toBeGreaterThan(0);
      late.resolve();
      await settle();
      expect(counts(h)).toEqual(before);
    },
    TIMEOUT_MS,
  );

  // Everything a collector files beside its records, as the diff, the graph and the rules read it.
  const judged = (h: Awaited<ReturnType<typeof stepHarness>>) => {
    const c = compositionOf(h.a);
    return structuredClone({
      receipts: h.a.receipts,
      evidence: h.a.evidence,
      ec2: c.ec2,
      platforms: c.platforms,
      platformEids: c.platformEids,
      vulnSources: c.vulnSources,
      trails: c.trails,
      regionalTrails: c.regionalTrails,
      trailBuckets: c.trailBuckets,
      orgPaths: c.orgPaths,
      eventScopes: c.eventScopes,
      signals: c.signals,
      unvisited: c.unvisited,
      deadman: c.deadman,
      state: c.state,
      notes: c.notes,
      preflight: c.preflight,
      preflightError: c.preflightError,
      egressProbe: c.egressProbe,
      died: c.died,
      rekey: c.rekey,
      inflight: c.inflight,
    });
  };
  const platforms = [
    { resource: "late", identity_class: "aws_engine", name: "rds/postgres", version: "16.1", reported_by: "aws" },
  ];
  const facts = { engines: [{ id: "late" }], clusters: [{ name: "late" }], pending_updates: [{ id: "late" }] };
  const LATE = {
    ec2: [
      ec2,
      "collectEc2",
      {
        egress: { addresses: ["198.51.100.9"], nat_gateway_ips: ["198.51.100.10"] },
        pins: { vpc_endpoint_ids: ["vpce-late"], enis: [], suspect_enis: [] },
        snapshot_block_public_access: "unblocked",
        instance_vpcs: { "i-late": "vpc-late" },
      },
    ],
    rds: [rds, "collectRds", { platforms, ...facts }],
    dataservices: [dataservices, "collectDataServices", { platforms, ...facts }],
    eks: [eks, "collectEks", { platforms, ...facts }],
    s3: [s3, "collectS3", { trail_bucket: { name: "late" } }],
    "cloudtrail-posture": [
      cloudtrailPosture,
      "collectCloudTrailPosture",
      { trails: [{ trail_arn: "arn:late", s3_bucket: "late" }] },
    ],
    orgs: [orgs, "collectOrgs", { paths: new Map([[HUB, "late"]]) }],
  } as const;

  it.each(Object.keys(LATE) as (keyof typeof LATE)[])(
    "a late %s answer changes nothing the later steps judge",
    async (collector) => {
      const [module, name, answer] = LATE[collector];
      const h = await stepHarness("collect_aws", 100, (id) => ({
        ...plan(id),
        cells: [cell("kms", HOME_REGION), cell(collector, collector === "orgs" ? "global" : HOME_REGION)],
      }));
      const late = gate<unknown>();
      let answered = false;
      vi.spyOn(module as unknown as Record<string, () => Promise<unknown>>, name).mockImplementationOnce(async () => {
        await late.promise;
        answered = true;
        return { receipt: { status: "OK", errors: [] }, ...answer };
      });
      expect((await h.under()).ok).toBe(false);
      await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
      const before = judged(h);
      late.resolve(undefined);
      await settle();
      expect(answered).toBe(true);
      expect(judged(h)).toEqual(before);
    },
    TIMEOUT_MS,
  );

  it("a late answer changes nothing the vulnerability step, which runs before the normaliser, has read", async () => {
    const h = await stepHarness("collect_aws", 100, (id) => ({ ...plan(id), cells: [cell("rds", HOME_REGION)] }));
    const late = gate<unknown>();
    vi.spyOn(rds, "collectRds").mockImplementationOnce(async () => {
      await late.promise;
      return { receipt: { status: "OK", errors: [] }, platforms, ...facts } as never;
    });
    expect((await h.under()).ok).toBe(false);
    await buildStages({ ...h.estate.deps(1), advisories: async () => null }).stages.vulns(h.ctx, h.a);
    const before = judged(h);
    late.resolve(undefined);
    await settle();
    expect(judged(h)).toEqual(before);
  });

  it("a late vulnerability step replaces nothing the rules read", async () => {
    const h = await stepHarness("collect_aws", 60_000, (id) => ({ ...plan(id), cells: [cell("kms", HOME_REGION)] }));
    await h.under();
    const late = gate<null>();
    const asked = gate<void>();
    const { stages } = buildStages({
      ...h.estate.deps(1),
      advisories: () => {
        asked.resolve();
        return late.promise;
      },
    });
    const running = stages.vulns(h.ctx, h.a);
    await asked.promise;
    await stages.normalise(h.ctx, h.a);
    const c = compositionOf(h.a);
    const { knowledge, vulns, vulnsOpen, vulnInventory } = c;
    const before = judged(h);
    late.resolve(null);
    await running;
    expect(c.knowledge).toBe(knowledge);
    expect({ vulns: c.vulns, vulnsOpen: c.vulnsOpen, vulnInventory: c.vulnInventory }).toEqual({
      vulns,
      vulnsOpen,
      vulnInventory,
    });
    expect(judged(h)).toEqual(before);
  });

  // The prior state answers `delay_ms` into the step, on the run's own clock; the calls the step's clients send after it
  // are the sweep's.
  const vulnsAfterPrior = async (delay_ms: number, release: (h: Harness, stop: AbortController) => Promise<void>) => {
    const h = await stepHarness("collect_aws", 60_000, (id) => ({ ...plan(id), cells: [cell("kms", HOME_REGION)] }));
    await h.under();
    const asked = gate<void>();
    const late = gate<void>();
    const sent: string[] = [];
    let state = 0;
    const s3 = {
      send: async () => {
        state += 1;
        asked.resolve();
        await late.promise;
        throw Object.assign(new Error("none"), { name: "NoSuchKey", $metadata: { httpStatusCode: 404 } });
      },
    };
    const c = compositionOf(h.a);
    c.store = new StateStore({ s3: s3 as never, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    c.trustedAnchor = { kind: "bound", run_id: RUN_A, state: {} } as never;
    const real = h.ctx.clients.client.bind(h.ctx.clients);
    vi.spyOn(h.ctx.clients, "client").mockImplementation(((...args: Parameters<typeof real>) => {
      const client = real(...args) as unknown as { send(...a: unknown[]): Promise<unknown> };
      return {
        send: (...a: [object, ...unknown[]]) => {
          sent.push(a[0].constructor.name);
          return client.send(...a);
        },
      };
    }) as never);
    const sweeps = vi.spyOn(vulnSources, "sweepVulnSources");
    const stop = new AbortController();
    const from = h.estate.clock.now();
    const deadline = { remaining: () => Math.max(0, 150_000 - (h.estate.clock.now() - from)) } as Deadline;
    const advisories = vi.fn(async () => null);
    const running = buildStages({ ...h.estate.deps(1), advisories }).stages.vulns(
      { ...h.ctx, signal: stop.signal, deadline },
      h.a,
    );
    await asked.promise;
    h.estate.clock.advance(delay_ms);
    await release(h, stop);
    const reads = state;
    late.resolve();
    await running;
    const spent = sweeps.mock.calls.map(([, , , input]) => input.deadline_ms - from);
    sweeps.mockRestore();
    return { h, sent, spent, advisories, more: state - reads };
  };

  it("the software sweep ends in time for the match, however long the prior state took", async () => {
    const quick = await vulnsAfterPrior(0, async () => undefined);
    expect(quick.spent).toEqual([90_000]);
    expect(quick.sent.length).toBeGreaterThan(0);
    const slow = await vulnsAfterPrior(70_000, async () => undefined);
    expect(slow.spent).toEqual([90_000]);
    expect((await vulnsAfterPrior(100_000, async () => undefined)).spent).toEqual([100_000]);
  });

  it.each([
    ["the step's abort", false],
    ["the abort and the close of recording", true],
  ])("a prior state that answers after %s starts no call", async (_name, close) => {
    const r = await vulnsAfterPrior(156_000, async (h, stop) => {
      stop.abort();
      if (close) await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
    });
    expect(r.sent).toEqual([]);
    expect(r.more).toBe(0);
    expect(r.advisories).not.toHaveBeenCalled();
    expect(compositionOf(r.h.a).knowledge?.record.none_reason).toBe("unread");
  });

  it("a late dead-man read files no receipt and no verdict", async () => {
    const h = await stepHarness("collect_aws", 60_000, plan);
    const late = gate<never>();
    const unread = () => late.promise;
    const read = deadmanReadsAfter(async () => ({}), {
      deadmanReads: () => ({
        describeMetricFilters: unread,
        describeAlarms: unread,
        listSubscriptionsByTopic: unread,
      }),
    })(h.ctx, h.a);
    await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
    const before = judged(h);
    late.resolve({} as never);
    await expect(read).rejects.toMatchObject({ name: "AbortError" });
    expect(judged(h)).toEqual(before);
    h.deadline.dispose();
    h.ctx.clients.destroy();
  });

  type Harness = Awaited<ReturnType<typeof stepHarness>>;
  const SELF_CHECK: Record<string, (h: Harness, late: Promise<void>) => Partial<StageDeps>> = {
    "sink preflight": (h, late) => {
      const { sink } = compositionOf(h.a);
      const real = sink.preflight.bind(sink);
      vi.spyOn(sink, "preflight").mockImplementation(async () => {
        await late;
        return { ...(await real()), slack_pinned: { team_id: "T0LATE", bot_id: "" } };
      });
      return {};
    },
    "refused sink preflight": (h, late) => {
      vi.spyOn(compositionOf(h.a).sink, "preflight").mockImplementation(async () => {
        await late;
        throw new Error("late");
      });
      return {};
    },
    "egress probe": (_h, late) => ({ egressProbe: () => late.then(() => "connected" as const) }),
    "stopped-run sweep": (_h, late) => {
      vi.spyOn(died, "sweepDied").mockImplementation(async () => {
        await late;
        return { started: [{ run_id: RUN_A, cause: "unknown" }] } as never;
      });
      return {};
    },
    "cadence session": (h, late) => {
      vi.spyOn(died, "sweepDied").mockResolvedValue({ started: [] } as never);
      h.ctx.run.cadence_signals = [{ code: "TICK_SKIPPED" } as never];
      const real = h.ctx.broker.hub.bind(h.ctx.broker);
      let asked = 0;
      vi.spyOn(h.ctx.broker, "hub").mockImplementation(async () => {
        asked += 1;
        if (asked === 2) await late;
        return real();
      });
      return {};
    },
    "S3 path read": (_h, late) => {
      vi.spyOn(s3Path, "checkS3Path").mockImplementation(async () => {
        await late;
        const receipt = failedReadReceipt("selfcheck", { account: HUB, region: HOME_REGION }, "ec2:Late", {});
        const signals = [{ code: "VPCE_PATH_FOREIGN_INTERFACE", account: HUB }];
        return { signals, receipt, gaps: ["late"], path: "created" } as never;
      });
      return { s3Path: () => ({}) as never };
    },
  };

  it.each(Object.keys(SELF_CHECK))("a late self-check changes nothing the rules read: %s", async (read) => {
    const h = await stepHarness("collect_aws", 60_000, plan);
    const late = gate<void>();
    const deps = SELF_CHECK[read]?.(h, late.promise);
    const { stages } = buildStages({ ...h.estate.deps(1), ...deps });
    try {
      const running = stages.selfcheck(h.ctx, h.a);
      const ended = expect(running).rejects.toMatchObject({ name: "AbortError" });
      await settle();
      await stages.normalise(h.ctx, h.a);
      const before = judged(h);
      late.resolve(undefined);
      await ended;
      expect(judged(h)).toEqual(before);
    } finally {
      vi.restoreAllMocks();
      h.deadline.dispose();
      h.ctx.clients.destroy();
    }
  });

  it("a late scheduled read adds nothing to the key rotation map the later steps read", async () => {
    const h = await stepHarness("collect_aws", 60_000, plan);
    const c = compositionOf(h.a);
    const hash = (key: string) => (v: string) => sha256Hex(`${key}|${v}`).slice(0, 32);
    const { detach, ...rotating } = withRekey(hash("new"), hash("old"));
    Object.assign(c, rotating, { detachRekey: detach });
    c.keyed("seen before the close");
    const late = gate<void>();
    const listed = gate<void>();
    const nothing = async () => ({ items: [], complete: true, outcome: { status: "covered" as const } });
    const unexpected = () => Promise.reject(new Error("unexpected detail read"));
    const distribution = {
      id: "ELATE",
      domain: "late.example",
      aliases: [],
      status: "Deployed",
      mode: "direct",
      enabled: true,
      staging: false,
      continuousDeploymentPolicyId: null,
      certificate: { CloudFrontDefaultCertificate: true },
      origins: [],
      groups: [],
      routes: [],
    };
    const cloudFront = {
      partition: "commercial",
      listDistributions: async () => {
        listed.resolve();
        await late.promise;
        return { ...(await nothing()), items: ["ELATE"] };
      },
      listDistributionTenants: nothing,
      listConnectionGroups: nothing,
      getDistribution: async () => ({ value: distribution }),
      getOriginAccessControl: unexpected,
      getVpcOrigin: unexpected,
    };
    const collectorHash = vi.fn(c.keyed);
    c.keyed = collectorHash;
    const read = scheduledReadsAfter(async () => ({}), { cloudFrontReads: () => cloudFront as never })(h.ctx, h.a);
    const ended = expect(read).rejects.toMatchObject({ name: "AbortError" });
    await listed.promise;
    await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
    const hashed = collectorHash.mock.calls.length;
    const before = judged(h);
    late.resolve();
    await ended;
    expect(collectorHash.mock.calls.length).toBeGreaterThan(hashed);
    expect(judged(h)).toEqual(before);
    expect(c.rekey?.get(hash("old")("seen before the close"))).toBe(hash("new")("seen before the close"));
    // The later steps still record what they hash themselves.
    c.keyed("named by a later step");
    expect(c.rekey?.has(hash("old")("named by a later step"))).toBe(true);
    h.deadline.dispose();
    h.ctx.clients.destroy();
  });

  it.each([true, false])("a billing read that answers late writes the inventory only while open: %s", async (open) => {
    const h = await stepHarness("collect_aws", 60_000, (id) => {
      const p = plan(id);
      return { ...p, org: { ...p.org, api_calls: 1 } };
    });
    const late = gate<number>();
    const asked = gate<void>();
    const putIfAbsent = vi.fn(async () => "written" as const);
    const read = footprintAfter(async () => ({}), {
      footprint: () => ({
        stacks: async () => ["wardensec-hub"],
        resources: async () => [
          { logical_id: "StateBucket", physical_id: BUCKET, type: "AWS::S3::Bucket", status: "CREATE_COMPLETE" },
        ],
        tagSearch: async () => [],
        billedLast30d: () => {
          asked.resolve();
          return late.promise;
        },
        store: { putIfAbsent },
      }),
    })(h.ctx, h.a);
    const ended = read.then(
      () => "wrote",
      (e: Error) => e.name,
    );
    await asked.promise;
    if (!open) closeCollection(compositionOf(h.a));
    late.resolve(12);
    expect(await ended).toBe(open ? "wrote" : "AbortError");
    expect(putIfAbsent).toHaveBeenCalledTimes(open ? 1 : 0);
    expect(compositionOf(h.a).inventory === null).toBe(!open);
    h.deadline.dispose();
    h.ctx.clients.destroy();
  });

  it("a cluster connection a collector asked for is not kept once it comes after the close", async () => {
    const h = await stepHarness("collect_k8s", 60_000, k8sPlan);
    const c = compositionOf(h.a);
    c.k8s = null;
    const late = gate<void>();
    const connect = (wait: Promise<void>) => ({
      k8sTransport: async () => {
        await wait;
        return h.estate.transport;
      },
    });
    const pending = transportFor(h.ctx, c, connect(late.promise));
    closeCollection(c);
    late.resolve();
    expect(await pending).toBe(h.estate.transport);
    expect(c.k8s).toBeNull();
    await transportFor(h.ctx, c, connect(Promise.resolve()));
    expect(c.k8s).toBe(h.estate.transport);
    h.deadline.dispose();
    h.ctx.clients.destroy();
  });

  it("hands the later steps arrays the collectors never held", async () => {
    const h = await stepHarness("collect_k8s", 60_000, k8sPlan);
    await h.under();
    const pins = { vpc_endpoint_ids: ["vpce-1"], enis: [{ id: "eni-1", role: "node", private_ip: null }] };
    const pinned = `${HUB}/${HOME_REGION}`;
    compositionOf(h.a).ec2.pins[pinned] = { ...pins, suspect_enis: [] } as never;
    const held = { ...compositionOf(h.a) };
    await buildStages(h.estate.deps(1)).stages.normalise(h.ctx, h.a);
    const c = compositionOf(h.a);
    const kept = h.a.evidence.length;
    expect(kept).toBeGreaterThan(0);
    c.evidence.push(...c.evidence.slice(0, 1));
    expect(h.a.evidence).toHaveLength(kept);
    // A container taken before the close is not the one read after it, and the ones read after it take no write.
    held.ec2.egress.addresses.push("198.51.100.9");
    held.platformEids.set("late", "late" as never);
    held.ec2.pins[pinned]?.vpc_endpoint_ids.push("vpce-late");
    Object.assign(pins.enis[0] as object, { id: "eni-late" });
    expect(c.ec2.pins[pinned]).toMatchObject({ vpc_endpoint_ids: ["vpce-1"], enis: [{ id: "eni-1" }] });
    expect(() => c.ec2.pins[pinned]?.vpc_endpoint_ids.push("vpce-late")).toThrow(TypeError);
    expect(() => Object.assign(c.ec2.pins[pinned]?.enis[0] as object, { id: "eni-late" })).toThrow(TypeError);
    expect(c.ec2.egress.addresses).not.toContain("198.51.100.9");
    expect(c.platformEids.has("late")).toBe(false);
    expect(() => c.ec2.egress.addresses.push("198.51.100.9")).toThrow(TypeError);
    expect(() => c.platforms.push(platforms[0] as never)).toThrow(TypeError);
  });
});

describe("collectK8sStage under its wall", () => {
  it("receipts a rejected resident transport and keeps the next cluster read", async () => {
    const transport = vi.fn<NonNullable<StageDeps["k8sTransport"]>>();
    const h = await stepHarness(
      "collect_k8s",
      60_000,
      (id) => ({
        ...k8sPlan(id),
        clusters: [WATCHED, RESIDENT],
        cells: [{ ...FROM_BUNDLE, via: "in_process" }, IN_PROCESS],
      }),
      (estate) => ({ k8sTransport: transport.mockResolvedValue(estate.transport) }),
    );
    compositionOf(h.a).k8s = null;
    transport.mockRejectedValueOnce(new Error("resident transport rejected"));
    const outcome = await h.under();
    expect(outcome).toMatchObject({ ok: true, value: { state: "PARTIAL" } });
    expect(h.a.receipts).toMatchObject([
      { collector: "k8s", cluster: WATCHED.name, status: "FAILED", errors: [{ api: "k8s:Connect" }] },
      { collector: "k8s", cluster: CLUSTER, status: "OK" },
    ]);
    expect(compositionOf(h.a).evidence.some((record) => record.source.cluster === CLUSTER)).toBe(true);
    if (h.a.plan === undefined) throw new Error("plan missing");
    const cov = coverageOf(h.a.plan, h.a.receipts, []);
    expect(
      coverageCounts(cov, { table: {}, accounts: {}, packs: ["core"], detector_packs: ["core"] }).collectors,
    ).toEqual([0, 1]);
  });

  it(
    "a cluster read cut short by the wall is K8S_PARTIAL and STEP_COLLECT_K8S_BREACHED, never OVERRAN",
    async () => {
      const { a, outcome } = await collectK8sUnderWall((signal) => abortsWith(signal), WALL_MS);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) throw new Error("unreachable");
      expect(outcome.breached).toBe(true);
      expect(outcome.value).toEqual({ state: "PARTIAL", note: "K8S_PARTIAL" });
      expect(a.receipts.map((r) => [r.collector, r.status, r.reason])).toEqual([["k8s", "PARTIAL", "Timeout"]]);
      const c = compositionOf(a);
      expect(c.notes).toEqual(expect.arrayContaining(["K8S_PARTIAL", "STEP_COLLECT_K8S_BREACHED"]));
      expect(c.notes).not.toContain("STEP_COLLECT_K8S_OVERRAN");
    },
    TIMEOUT_MS,
  );

  // Guards against two defects in one shape: taking "the first k8s cell" and keying the read to
  // the pod's own region whatever the cell said. With a second cluster in the plan the first defect reads this
  // cluster's API under another cluster's name — every k8s eid in the estate mis-keyed, silently.
  it(
    "reads the in-process cell and keys it to that cell's own cluster and region, never a bundle cell that comes first",
    async () => {
      const { a, outcome } = await collectK8sUnderWall((_signal, _clock, real) => real(), 60_000, k8sPlanWithBundle);
      expect(outcome.ok).toBe(true);
      expect(a.receipts.map((r) => [r.collector, r.cluster])).toEqual([["k8s", CLUSTER]]);
      const records = compositionOf(a).evidence.filter((r) => r.kind.startsWith("k8s."));
      expect(records.length).toBeGreaterThan(0);
      expect([...new Set(records.map((r) => r.source.cluster))]).toEqual([CLUSTER]);
      expect([...new Set(records.map((r) => r.source.region))]).toEqual([HOME_REGION]);
      // The bundle cluster was planned and nothing read it: no receipt, no records, and the lifecycle holds
      // every account-wide k8s claim until an ingest lands.
      expect(a.receipts.some((r) => r.cluster === WATCHED.name)).toBe(false);
    },
    TIMEOUT_MS,
  );

  it(
    "a whole cluster receipt that merely landed past the wall is STEP_COLLECT_K8S_OVERRAN",
    async () => {
      const wall = 5_000;
      const { a, outcome } = await collectK8sUnderWall((_signal, clock, real) => {
        clock.advance(wall + 1);
        return real();
      }, wall);
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) throw new Error("unreachable");
      expect(outcome.breached).toBe(true);
      expect(outcome.value).toEqual({});
      expect(a.receipts.map((r) => [r.collector, r.status])).toEqual([["k8s", "OK"]]);
      expect(compositionOf(a).notes).toEqual(["STEP_COLLECT_K8S_OVERRAN"]);
    },
    TIMEOUT_MS,
  );
});

// Dependent reads cannot produce a result before their prerequisite succeeds. For the
// scheduled listing, dead-man scope, and measurement listing cells the next healthy
// attempt receives its own readable input. DescribeAlarms supplies the SNS topic list,
// so when the alarm or its last topic is unread we assert the independent filter result.
// A deadline ends its own stage; a later independent read is tested with a fresh signal.
const matrixFaults = [
  ["throw", "TypeError"],
  ["reject", "UnknownError"],
  ["deny", "AccessDenied"],
  ["throttle", "ThrottlingException"],
  ["timeout", "TimeoutError"],
  ["deadline", "TimeoutError"],
] as const;

const retryFaults = matrixFaults.filter(([kind]) => kind === "deny" || kind === "throttle" || kind === "timeout");

function failedSdkRead(error: Error) {
  const handle = vi.fn(() => Promise.reject(error));
  return {
    handle,
    clientConfig: {
      region: HOME_REGION,
      credentials: { accessKeyId: "fixture", secretAccessKey: "fixture" },
      maxAttempts: RETRY.maxAttempts,
      retryMode: RETRY.mode,
      requestHandler: { handle },
    },
  };
}

// The estate fixtures stub the service prototypes. Use the inherited SDK send only on
// these two clients so their request handlers exercise retry middleware.
function useSdkTransport(client: S3Client | ECSClient): void {
  const sdk = Object.getPrototypeOf(Object.getPrototypeOf(client)) as { send: unknown };
  Object.defineProperty(client, "send", { value: sdk.send });
}

const MATRIX_PATH_REGISTRY_IDS = {
  "AWS collector": "aws_collector",
  "broker session": "broker_session",
  "resident Kubernetes": "resident_k8s_connect",
  "ECS egress output": "ecs_egress_output",
  "dead-man": "deadman_filters",
  "tick overlay": "tick_overlay_list",
  "measurement request": "measurement_request",
  "scheduled listing": "scheduled_listing",
  "baseline listing": "baseline_listing",
  "footprint ListStacks": "footprint_list_stacks",
  "footprint ListStackResources": "footprint_list_stack_resources",
  "footprint GetResources": "footprint_tag_search",
  "footprint EC2 DescribeAddresses": "footprint_ec2_addresses",
  "dead-man hub scope": "deadman_hub_scope",
  "dead-man DescribeAlarms": "deadman_alarms",
  "dead-man ListSubscriptionsByTopic": "deadman_subscriptions",
  "overlay GetObject": "tick_overlay_get",
  "measurement ListObjectsV2": "measurement_list",
  "manifest GetObject": "manifest_chain_get",
  "baseline snapshot GetObject": "baseline_snapshot",
  "baseline board GetObject": "baseline_board",
  "baseline shown-state": "baseline_shown",
  "manifest observations sidecar GetObject": "manifest_observations_sidecar",
} as const satisfies Record<string, ScanReadId>;

const RETRY_PATH_REGISTRY_IDS = {
  "held observations sidecar": "held_observations_sidecar",
  "footprint ECS DescribeTasks": "footprint_ecs_tasks",
} as const satisfies Record<string, ScanReadId>;

const matrixPaths = Object.keys(MATRIX_PATH_REGISTRY_IDS) as (keyof typeof MATRIX_PATH_REGISTRY_IDS)[];
const retryMatrixPaths = Object.keys(RETRY_PATH_REGISTRY_IDS) as (keyof typeof RETRY_PATH_REGISTRY_IDS)[];

for (const id of [...Object.values(MATRIX_PATH_REGISTRY_IDS), ...Object.values(RETRY_PATH_REGISTRY_IDS)]) {
  if (!(id in SCAN_READ_REGISTRY)) throw new Error(`Unregistered matrix path id: ${id}`);
}

function matrixError(kind: (typeof matrixFaults)[number][0], code: string): Error {
  return Object.assign(new Error(kind), { name: code === "UnknownError" ? "Error" : code });
}

function matrixFailure(kind: (typeof matrixFaults)[number][0], error: Error, stop?: AbortController): Promise<never> {
  if (kind === "throw") throw error;
  if (kind === "deadline" && stop !== undefined) {
    return new Promise((_, reject) => {
      setImmediate(() => {
        stop.abort(error);
        reject(error);
      });
    });
  }
  return Promise.reject(error);
}

const falseClean = /drift:\s*none|nothing (?:has )?drifted|every self-check passed|coverage is clean/i;

interface MatrixProjection {
  receipt?: CollectorReceipt | undefined;
  code: string;
  healthy: boolean;
  plan: ScopePlan;
  denial?: { operation: string; permission: string; role: string };
  footprint?: { cli: string; console: string };
  coverageToCheck?: Coverage;
  // A scheduler skip has no run, inventory or receipt by design. Its stored skip reason is the visible result.
  skipped?: { run: boolean; reason?: string; cause?: string; sentence: string };
}

function assertMatrixCell({
  receipt,
  code,
  healthy,
  plan,
  denial,
  footprint,
  skipped,
  coverageToCheck,
}: MatrixProjection): void {
  expect(healthy, "independent read result").toBe(true);
  if (skipped !== undefined) {
    expect(skipped).toMatchObject({ run: false, reason: "unreadable", cause: code });
    expect(skipped.sentence).not.toMatch(falseClean);
    return;
  }
  if (receipt === undefined) throw new Error("Failed read has no receipt");
  expect(receipt.status).not.toBe("OK");
  expect(
    receipt.errors.some((entry) => entry.code === code && (denial === undefined || entry.api === denial.operation)),
    "failure class",
  ).toBe(true);
  if (denial !== undefined) {
    expect(receipt.read_observations).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ denial: { permission: denial.permission, role: denial.role } }),
      ]),
    );
  }
  if (footprint !== undefined) {
    expect(footprint.cli).not.toMatch(falseClean);
    expect(footprint.console).not.toMatch(falseClean);
  }
  const all = coverageOf(plan, [receipt], []);
  const coverage = { ...all, planned_collectors: [receipt.collector] };
  const digest = { ...coverageInput(), coverage };
  expect(
    coverageCounts(coverageToCheck ?? coverage, {
      table: {},
      accounts: {},
      packs: ["core"],
      detector_packs: ["core"],
    }).collectors[0],
  ).toBe(0);
  const manifest = manifestFor(digest.run.run_id, { coverage, state: "PARTIAL" });
  const view = { manifest, run_id: manifest.run_id, latest: true, post: null, board: null };
  const cli = renderRun(view);
  expect(cli).toContain(receipt.status);
  expect(cli).not.toMatch(falseClean);
  const { manifest: rendered } = JSON.parse(showJson({ kind: "run", view })) as {
    manifest: { coverage: { receipts: CollectorReceipt[] } };
  };
  expect(rendered.coverage.receipts.some((entry) => key(entry) === key(receipt) && entry.status === "OK")).toBe(false);
  const board = buildDashboardInput({
    digest,
    coverage,
    findings: [],
    handles: new HandleTable({ rng: seededRng(8) }),
    accounts: [{ id: receipt.account }],
    verdicts: null,
    suppressions: [],
    finished: manifest.finished,
    links: dashboardLinks(),
    history: null,
  });
  expect(board.coverage.receipts).toEqual(
    expect.arrayContaining([expect.objectContaining({ collector: receipt.collector, status: receipt.status })]),
  );
  expect(
    board.coverage.receipts.some(
      (entry) =>
        entry.collector === receipt.collector &&
        entry.account === receipt.account &&
        entry.region === receipt.region &&
        entry.cluster === receipt.cluster &&
        entry.status === "OK",
    ),
  ).toBe(false);
  const overlay = receipt.read_observations?.find(({ subject }) => subject === "tick_overlay");
  if (overlay !== undefined) {
    expect(overlay.status).not.toBe("absent");
    const detail =
      overlay.status === "stale"
        ? `tick_overlay: ${overlay.previous_run_id} at ${overlay.observed_at}`
        : "tick_overlay";
    expect(board.coverage.receipts).toEqual(
      expect.arrayContaining([expect.objectContaining({ status: overlay.status, detail })]),
    );
  }
}

describe("matrix witness rejects false recovery evidence", () => {
  const scope = { account: HUB, region: HOME_REGION };
  const layout = plan(RUN_B);
  const receipt = failedReadReceipt(
    "selfcheck",
    scope,
    "s3:GetObject",
    { name: "AccessDenied" },
    {
      role: HUB_ROLE_ARN,
    },
  );
  const ok = { ...receipt, status: "OK" as const, next_token_exhausted: true };
  delete ok.reason;
  const clean = { ...coverageOf(layout, [ok], []), planned_collectors: ["selfcheck" as const] };
  const good: MatrixProjection = {
    receipt,
    code: "AccessDenied",
    healthy: true,
    plan: layout,
    denial: { operation: "s3:GetObject", permission: "s3:GetObject", role: HUB_ROLE_ARN },
    footprint: { cli: "Drift is unknown", console: "Stack was unread" },
  };
  it.each([
    ["failure class", { code: "TimeoutError" }],
    ["healthy result", { healthy: false }],
    ["coverage", { coverageToCheck: clean }],
    ["CLI clean claim", { footprint: { cli: "Drift: none", console: "Stack was unread" } }],
    ["console clean claim", { footprint: { cli: "Drift is unknown", console: "Nothing has drifted" } }],
  ] as const)("rejects a bad %s", (_name, bad) => {
    expect(() => assertMatrixCell({ ...good, ...bad })).toThrow();
  });
});

it("attributes dead-man scope denial to the metric-filter read and hub role", async () => {
  const h = await stepHarness("collect_aws", 60_000, plan);
  try {
    h.a.hub = await h.ctx.broker.hub();
    vi.spyOn(h.ctx.broker, "scope").mockImplementation(() => {
      throw Object.assign(new Error("denied"), { name: "AccessDenied" });
    });
    await deadmanReadsAfter(async () => ({}), {})(h.ctx, h.a);
    expect(h.a.receipts.at(-1)?.read_observations).toMatchObject([
      {
        subject: "logs:DescribeMetricFilters",
        denial: {
          permission: "logs:DescribeMetricFilters",
          role: h.a.hub.role_arn,
        },
      },
    ]);
  } finally {
    h.deadline.dispose();
    h.ctx.clients.destroy();
  }
});

it.each([
  { baseline: "unparsable", state: "COMPLETE", note: "BOOTSTRAP" },
  { baseline: "unread", state: "PARTIAL", note: "STATE_UNREADABLE" },
] as const)("distinguishes a $baseline baseline as $state", async ({ baseline, state, note }) => {
  const estate = makeOfflineEstate();
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const run = () =>
    runLifecycle({ config, env: ENV, paths, clock: estate.clock, log: silentLog, ...buildStages(estate.deps(1)) });

  const prior = await run();
  expect(prior.state).toBe("COMPLETE");
  estate.clock.advance(86_400_000);
  const key = stateKeys.snapshot(INSTANCE, prior.run_id);
  const stored = estate.bucket.objects.get(key);
  if (stored === undefined) throw new Error("prior run did not write a snapshot");
  if (baseline === "unparsable") {
    const snapshot = JSON.parse(gunzipSync(stored).toString("utf8")) as { schema_version: number };
    snapshot.schema_version = 999;
    estate.bucket.objects.set(key, gzipSync(Buffer.from(JSON.stringify(snapshot))));
  } else {
    estate.bucket.failGet = (objectKey) => (objectKey === key ? matrixError("deny", "AccessDenied") : null);
  }

  const result = await run();
  expect(result.state).toBe(state);
  expect(result.steps.find((step) => step.name === "scope")?.note).toBe(note);
  expect(result.artifacts.baseline?.run_id).toBeNull();
  expect(result.artifacts.receipts.some((r) => r.collector === "ec2" && r.status === "OK")).toBe(true);
  const failed = result.artifacts.receipts.find((r) =>
    r.read_observations?.some((observation) => observation.subject === "baseline_snapshot"),
  );
  if (baseline === "unparsable") {
    expect(result.artifacts.changes.map((change) => change.kind)).toContain("NEW");
    expect(result.artifacts.changes.every((change) => change.kind === "NEW")).toBe(true);
    expect(failed).toBeUndefined();
    expect(result.artifacts.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ facts: expect.objectContaining({ code: "COVERAGE_GAP", subject: "state_bucket" }) }),
      ]),
    );
  } else {
    expect(result.artifacts.changes).toEqual([]);
    expect(compositionOf(result.artifacts).digest?.baseline?.standing).toBeDefined();
    const digest = renderedDigest(result).parent.map(messageText).join("\n");
    expect(digest).toContain("The baseline was not compared in this run.");
    expect(digest).not.toMatch(/first run|none of this is new activity/i);
    expect(digest).not.toMatch(falseClean);
    const plan = result.artifacts.plan;
    if (plan === undefined) throw new Error("scan plan missing");
    assertMatrixCell({
      receipt: failed,
      plan,
      code: "AccessDenied",
      healthy: true,
      denial: { operation: "s3:GetObject", permission: "s3:GetObject", role: HUB_ROLE_ARN },
    });
  }
});

it.each([
  ...matrixPaths.flatMap((path) => matrixFaults.map(([kind, code]) => ({ path, kind, code }))),
  ...retryMatrixPaths.flatMap((path) => retryFaults.map(([kind, code]) => ({ path, kind, code }))),
])(
  "read recovery matrix: $path / $kind",
  async ({ path, kind, code }) => {
    const error = matrixError(kind, code);
    if (path === "AWS collector") {
      const result = await collectUnderBreach(
        (signal) => (kind === "deadline" ? abortsWith(signal) : matrixFailure(kind, error)),
        1_500,
      );
      const failed = result.a.receipts.find((r) => key(r) === HUNG);
      if (failed === undefined || result.a.plan === undefined) throw new Error("AWS gap was not recorded");
      expect(failed.errors.some((e) => e.code === (kind === "deadline" ? "StageDeadlineReached" : code))).toBe(true);
      if (kind === "deny") {
        const role = (await result.ctx.broker.hub()).role_arn;
        expect(role).not.toBeNull();
        expect(failed.read_observations).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ subject: "kms:ListKeys", denial: { permission: "kms:ListKeys", role } }),
          ]),
        );
      }
      assertMatrixCell({
        receipt: failed,
        code: kind === "deadline" ? "StageDeadlineReached" : code,
        plan: result.a.plan,
        healthy: result.a.receipts.some((r) => r.collector === "kms" && r.region === HOME_REGION && r.status === "OK"),
        ...(kind === "deny"
          ? { denial: { operation: "kms:ListKeys", permission: "kms:ListKeys", role: HUB_ROLE_ARN } }
          : {}),
      });
      return;
    }
    if (path === "held observations sidecar") {
      const estate = makeOfflineEstate();
      installAwsMocks(estate.clock, estate.scenario);
      const fullPaths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const logPaths = makeEstate({ modelsLock: null, config: `${ESTATE_CONFIG_YAML}scan:\n  profile: log\n` });
      const random = deterministicRandom("held-observations");
      const common = { env: ENV, clock: estate.clock, log: silentLog, random };
      const full = buildStages(estate.deps(1));
      const prior = await runLifecycle({
        ...common,
        config: loadConfig({ paths: fullPaths, env: {}, needs: NEEDS_RUN }),
        paths: fullPaths,
        ...full,
        stages: {
          ...full.stages,
          rules: (ctx, a) => {
            a.receipts.push(absentReadReceipt({ account: HUB, region: HOME_REGION }, "tick_overlay"));
            return full.stages.rules(ctx, a);
          },
        },
      });
      expect(prior.state).toBe("COMPLETE");
      const key = stateKeys.readObservations(INSTANCE, prior.run_id);
      expect(estate.bucket.objects.has(key)).toBe(true);
      estate.clock.advance(3_600_000);
      const { clientConfig, handle } = failedSdkRead(error);
      const s3 = new S3Client(clientConfig);
      useSdkTransport(s3);
      const refusing = new StateStore({ s3, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      const log = buildStages(estate.deps(2));
      try {
        const result = await runLifecycle({
          ...common,
          config: loadConfig({ paths: logPaths, env: {}, needs: NEEDS_RUN }),
          paths: logPaths,
          baseline: log.baseline,
          stages: {
            ...log.stages,
            rules: async (ctx, a) => {
              expect(ctx.state).toBe("COMPLETE");
              const get = StateStore.prototype.getBytes;
              const fault = vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (
                this: StateStore,
                objectKey,
                max,
                signal,
              ) {
                return get.call(objectKey === key ? refusing : this, objectKey, max, signal);
              });
              try {
                return await log.stages.rules(ctx, a);
              } finally {
                fault.mockRestore();
              }
            },
          },
        });
        expect(handle).toHaveBeenCalledTimes(kind === "deny" ? 1 : RETRY.maxAttempts);
        expect(result.steps.find((step) => step.name === "rules")?.state).toBe("PARTIAL");
        expect(result.state).toBe("PARTIAL");
        expect(result.artifacts.manifest?.state).toBe("PARTIAL");
        const held = compositionOf(result.artifacts).held;
        const plan = result.artifacts.plan;
        if (plan === undefined) throw new Error("log scan plan missing");
        assertMatrixCell({
          receipt: result.artifacts.manifest?.coverage.receipts.find((r) =>
            r.read_observations?.some((o) => o.subject === "receipt_observations"),
          ),
          code,
          healthy: held?.status === "read" && held.run_id === prior.run_id && held.evidence.length > 0,
          // The helper scores the failed scope in isolation from the log profile's plan receipts.
          plan: { ...plan, receipts: [] },
          ...(kind === "deny"
            ? { denial: { operation: "s3:GetObject", permission: "s3:GetObject", role: HUB_ROLE_ARN } }
            : {}),
        });
      } finally {
        s3.destroy();
      }
      return;
    }
    if (path === "footprint ECS DescribeTasks") {
      const { clientConfig, handle } = failedSdkRead(error);
      const ecs = new ECSClient(clientConfig);
      useSdkTransport(ecs);
      const task = `arn:aws:ecs:${HOME_REGION}:${HUB}:task/wardensec/${"a".repeat(32)}`;
      const h = await stepHarness("collect_aws", 60_000, plan, () => ({
        footprint: () => ({
          stacks: async () => ["wardensec-hub"],
          resources: async () => [
            {
              logical_id: "StateBucket",
              physical_id: BUCKET,
              type: "AWS::S3::Bucket",
              status: "CREATE_COMPLETE",
            },
          ],
          tagSearch: (at, _id, onFailure) =>
            at.region !== HOME_REGION
              ? Promise.resolve([])
              : footprintOwners(
                  at,
                  [task],
                  {
                    ecs: () => ecs,
                    ec2: () => {
                      throw new Error("unexpected EC2 ownership read");
                    },
                    eks: () => {
                      throw new Error("unexpected EKS ownership read");
                    },
                  },
                  onFailure,
                ),
          store: { putIfAbsent: async () => "written" },
        }),
      }));
      try {
        h.a.hub = await h.ctx.broker.hub();
        const outcome = await h.under();
        expect(outcome.ok).toBe(true);
        expect(handle).toHaveBeenCalledTimes(kind === "deny" ? 1 : RETRY.maxAttempts);
        const inventory = compositionOf(h.a).inventory;
        if (inventory == null || h.a.plan === undefined) throw new Error("inventory or scan plan missing");
        assertMatrixCell({
          receipt: h.a.receipts.find((r) => r.errors.some((e) => e.api === "ecs:DescribeTasks")),
          code,
          healthy: inventory.rows.some((row) => row.origin === "stack:wardensec-hub" && row.state === "present"),
          plan: h.a.plan,
          ...(kind === "deny"
            ? { denial: { operation: "ecs:DescribeTasks", permission: "ecs:DescribeTasks", role: HUB_ROLE_ARN } }
            : {}),
          footprint: {
            cli: footprintText(inventory).join("\n"),
            console: footprintSections({ kind: "inventory", inventory }),
          },
        });
      } finally {
        ecs.destroy();
      }
      return;
    }
    if (path.startsWith("baseline ")) {
      const estate = makeOfflineEstate();
      installAwsMocks(estate.clock, estate.scenario);
      const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const stop = new AbortController();
      const stages = buildStages(estate.deps(1));
      if (path === "baseline listing") {
        vi.spyOn(StateStore.prototype, "listRuns").mockImplementation(() => matrixFailure(kind, error, stop));
      } else {
        const prior = await runLifecycle({ config, env: ENV, paths, clock: estate.clock, log: silentLog, ...stages });
        estate.clock.advance(86_400_000);
        const id = prior.run_id;
        if (path === "baseline snapshot GetObject") {
          const read = StateStore.prototype.getBaselineSnapshot;
          vi.spyOn(StateStore.prototype, "getBaselineSnapshot").mockImplementation(function (
            this: StateStore,
            run,
            pin,
            signal,
          ) {
            return run === id && pin === undefined
              ? matrixFailure(kind, error, stop)
              : read.call(this, run, pin, signal);
          });
        } else if (path === "baseline board GetObject") {
          const read = StateStore.prototype.getFindings;
          vi.spyOn(StateStore.prototype, "getFindings").mockImplementation(function (this: StateStore, run, signal) {
            return run === id ? matrixFailure(kind, error, stop) : read.call(this, run, signal);
          });
        } else {
          const read = StateStore.prototype.getDashboardRunInput;
          vi.spyOn(StateStore.prototype, "getDashboardRunInput").mockImplementation(function (
            this: StateStore,
            run,
            signal,
          ) {
            return run === id ? matrixFailure(kind, error, stop) : read.call(this, run, signal);
          });
        }
      }
      const result = await runLifecycle({
        config,
        env: ENV,
        paths,
        clock: estate.clock,
        log: silentLog,
        ...stages,
        baseline: (ctx, artifacts) => stages.baseline({ ...ctx, signal: stop.signal }, artifacts),
      });
      const subject =
        path === "baseline listing"
          ? "baseline_history"
          : path === "baseline snapshot GetObject"
            ? "baseline_snapshot"
            : path === "baseline board GetObject"
              ? "baseline_board"
              : "baseline_shown";
      const failed = result.artifacts.receipts.find((r) => r.read_observations?.some((o) => o.subject === subject));
      if (failed === undefined || result.artifacts.plan === undefined) throw new Error("baseline gap was not recorded");
      expect(failed.errors.some((e) => e.code === code)).toBe(true);
      expect(result.artifacts.changes).toEqual([]);
      expect(stop.signal.aborted).toBe(kind === "deadline");
      assertMatrixCell({
        receipt: failed,
        code,
        plan: result.artifacts.plan,
        healthy: result.artifacts.receipts.some((r) => r.collector === "ec2" && r.status === "OK"),
        ...(kind === "deny"
          ? {
              denial: {
                operation: path === "baseline listing" ? "s3:ListObjectsV2" : "s3:GetObject",
                permission: path === "baseline listing" ? "s3:ListBucket" : "s3:GetObject",
                role: HUB_ROLE_ARN,
              },
            }
          : {}),
      });
      return;
    }
    if (path === "ECS egress output" || path.startsWith("footprint ")) {
      const stop = new AbortController();
      const place = { account: HUB, region: HOME_REGION };
      const other = { account: HUB, region: OTHER_REGION };
      const instance = `arn:aws:ec2:${HOME_REGION}:${HUB}:instance/i-12345678`;
      const healthyStack = {
        logical_id: "StateBucket",
        physical_id: "wardensec-state-123456789012-abcdefgh",
        type: "AWS::S3::Bucket",
        status: "CREATE_COMPLETE",
      };
      const callbacks = mockClient(EC2Client);
      callbacks.on(DescribeAddressesCommand).callsFake(() => matrixFailure(kind, error, stop));
      const api =
        path === "footprint ListStacks"
          ? "cloudformation:ListStacks"
          : path === "footprint ListStackResources"
            ? "cloudformation:ListStackResources"
            : path === "footprint GetResources"
              ? "tag:GetResources"
              : path === "footprint EC2 DescribeAddresses"
                ? "ec2:DescribeAddresses"
                : "cloudformation:DescribeStacks";
      const result = await runFootprint({
        sources: {
          stacks: (at) => {
            if (at.region === OTHER_REGION) return Promise.resolve(["wardensec-hub"]);
            return path === "footprint ListStacks"
              ? matrixFailure(kind, error, stop)
              : Promise.resolve(["wardensec-ecs"]);
          },
          resources: (_stack, at) =>
            at.region === HOME_REGION && path === "footprint ListStackResources"
              ? matrixFailure(kind, error, stop)
              : Promise.resolve(at.region === OTHER_REGION ? [healthyStack] : []),
          tagSearch: (at, _id, onFailure) => {
            if (at.region !== HOME_REGION) return Promise.resolve([]);
            if (path === "footprint GetResources") return matrixFailure(kind, error, stop);
            if (path !== "footprint EC2 DescribeAddresses") return Promise.resolve([]);
            return footprintOwners(
              at,
              [instance.replace("instance/i-12345678", "elastic-ip/eipalloc-1234")],
              {
                ec2: () => new EC2Client({}),
                ecs: () => {
                  throw new Error("unexpected ECS read");
                },
                eks: () => {
                  throw new Error("unexpected EKS read");
                },
              },
              onFailure,
            );
          },
          store: { putIfAbsent: async () => "written" },
          ...(path === "ECS egress output" ? { ecsRuntimeFacts: () => matrixFailure(kind, error, stop) } : {}),
        },
        install_id: "abcdefgh",
        run_id: RUN_B,
        at: "2026-10-20T08:00:00Z",
        places: [other, place],
        signal: stop.signal,
        remaining: () => 3_000,
        roleOf: () => HUB_ROLE_ARN,
      });
      const failed = result.receipts.find(
        (entry) => entry.region === HOME_REGION && entry.errors.some((item) => item.api === api),
      );
      // A spent stage cannot start a later resource read. The next stage's healthy result is read with a fresh signal.
      const healthyInventory =
        kind === "deadline"
          ? (
              await runFootprint({
                sources: {
                  stacks: () => Promise.resolve(["wardensec-hub"]),
                  resources: () => Promise.resolve([healthyStack]),
                  tagSearch: () => Promise.resolve([]),
                  store: { putIfAbsent: () => Promise.resolve("written") },
                },
                install_id: "abcdefgh",
                run_id: RUN_A,
                at: "2026-10-20T08:00:00Z",
                places: [other],
                signal: new AbortController().signal,
              })
            ).inventory
          : result.inventory;
      assertMatrixCell({
        receipt: failed,
        code: kind === "deadline" && path !== "ECS egress output" ? "StageDeadlineReached" : code,
        healthy: healthyInventory.rows.some((row) => row.origin === "stack:wardensec-hub" && row.state === "present"),
        plan: plan(RUN_B),
        ...(kind === "deny" ? { denial: { operation: api, permission: api, role: HUB_ROLE_ARN } } : {}),
        footprint: {
          cli: footprintText(result.inventory).join("\n"),
          console: footprintSections({ kind: "inventory", inventory: result.inventory }),
        },
      });
      return;
    }
    const transport = vi.fn<NonNullable<StageDeps["k8sTransport"]>>();
    const h = await stepHarness(
      path === "resident Kubernetes" ? "collect_k8s" : "collect_aws",
      60_000,
      path === "resident Kubernetes"
        ? (id) =>
            kind === "deadline"
              ? k8sPlan(id)
              : {
                  ...k8sPlan(id),
                  clusters: [WATCHED, RESIDENT],
                  cells: [{ ...FROM_BUNDLE, via: "in_process" }, IN_PROCESS],
                }
        : (id) => ({
            ...plan(id),
            cells: [
              {
                ...cell("accessanalyzer", OTHER_REGION),
                ...(path === "broker session" ? { account: "222222222222", session: "spoke" as const } : {}),
              },
              cell("kms", HOME_REGION),
            ],
          }),
      (estate) => ({ k8sTransport: transport.mockResolvedValue(estate.transport) }),
    );
    const stop = new AbortController();
    const ctx = { ...h.ctx, signal: stop.signal };
    const store = new StateStore({ s3: h.estate.bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    try {
      let independent = false;
      h.a.hub = await ctx.broker.hub();
      if (path === "scheduled listing") {
        const listing = vi.spyOn(store, "listRunsSince").mockImplementation(() => matrixFailure(kind, error, stop));
        const deps = {
          config: ctx.run.config,
          schedule: defaultSchedule("ledger"),
          store,
          run_id: ctx.run.run_id,
          now: new Date(ctx.run.clock.now()),
          clock: ctx.run.clock,
          signal: stop.signal,
          log: silentLog,
          hostname: undefined,
        };
        const verdict = await evaluateGate(deps);
        listing.mockRestore();
        const healthy = await evaluateGate({ ...deps, signal: new AbortController().signal });
        assertMatrixCell({ code, healthy: healthy.run, plan: plan(RUN_B), skipped: verdict });
        return;
      }
      const c = compositionOf(h.a);
      if (path === "broker session") {
        const sts = ctx.clients.client("sts", { account: HUB, region: HOME_REGION });
        const mock = mockClient(sts);
        mock.on(AssumeRoleCommand).callsFake(() => matrixFailure(kind, error, stop));
        try {
          await ctx.broker.spoke("222222222222");
        } finally {
          mock.restore();
        }
        await h.under();
        independent = h.a.receipts.some((r) => r.collector === "kms" && r.status === "OK");
      } else if (path === "resident Kubernetes") {
        c.k8s = null;
        let attempts = kind === "throttle" || kind === "timeout" ? 3 : 1;
        transport.mockImplementation(() =>
          attempts-- > 0 ? matrixFailure(kind, error, stop) : Promise.resolve(h.estate.transport),
        );
        await collectK8sStage({ k8sTransport: transport })(ctx, h.a);
        if (kind === "deadline") {
          // A different stage owns the next healthy read when this stage's wall was reached.
          await collectK8sStage({ k8sTransport: transport })({ ...ctx, signal: new AbortController().signal }, h.a);
        }
        independent =
          h.a.receipts.some((r) => r.collector === "k8s" && r.cluster === CLUSTER && r.status === "OK") &&
          c.evidence.some((record) => record.source.cluster === CLUSTER);
      } else if (path.startsWith("dead-man")) {
        const topic = `arn:aws:sns:${HOME_REGION}:${HUB}:wardensec-pager`;
        const ports = {
          describeMetricFilters: async () =>
            path === "dead-man" ? matrixFailure(kind, error, stop) : { metricFilters: [] },
          describeAlarms: async () =>
            path === "dead-man DescribeAlarms"
              ? matrixFailure(kind, error, stop)
              : { MetricAlarms: [{ AlarmName: deadmanAlarmName(""), AlarmActions: [topic] }] },
          listSubscriptionsByTopic: async () =>
            path === "dead-man ListSubscriptionsByTopic" ? matrixFailure(kind, error, stop) : { Subscriptions: [] },
        };
        if (path === "dead-man hub scope") {
          const original = ctx.broker.scope.bind(ctx.broker);
          vi.spyOn(ctx.broker, "scope").mockImplementationOnce((...args) => {
            if (kind === "deadline") stop.abort(error);
            if (args[0] !== HUB) return original(...args);
            throw error;
          });
        }
        await deadmanReadsAfter(async () => ({}), { deadmanReads: () => ports })(ctx, h.a);
        const reads = c.deadman;
        if (path === "dead-man hub scope") {
          await deadmanReadsAfter(async () => ({}), { deadmanReads: () => ports })(
            { ...ctx, signal: new AbortController().signal },
            h.a,
          );
          independent = compositionOf(h.a).deadman?.alarm.status === "read";
        } else {
          independent = path === "dead-man" ? reads?.alarm.status === "read" : reads?.filters.status === "read";
        }
      } else if (path.startsWith("measurement ")) {
        c.store = store;
        c.authority = { state: { degraded: null } } as NonNullable<typeof c.authority>;
        const list = vi
          .spyOn(store, "listMeasureRequests")
          .mockImplementation(() =>
            path === "measurement ListObjectsV2"
              ? matrixFailure(kind, error, stop)
              : Promise.resolve({ ids: [RUN_B, RUN_A], truncated: false }),
          );
        const readRequests = vi.spyOn(store, "getMeasureRequest").mockImplementation((id) =>
          id === RUN_B
            ? matrixFailure(kind, error, stop)
            : Promise.resolve({
                v: 1,
                kind: "measure",
                instance_id: INSTANCE,
                created: h.estate.clock.iso(),
                actor: "fixture",
                change: { id },
              }),
        );
        const first = await readMeasureAsks(ctx, h.a);
        expect(first.unread).toBe(true);
        if (kind === "deadline" || path === "measurement ListObjectsV2") {
          list.mockResolvedValue({ ids: [RUN_A], truncated: false });
          independent =
            (await readMeasureAsks({ ...ctx, signal: new AbortController().signal }, h.a)).asks.length === 1;
        } else {
          independent = first.asks.some((ask) => (ask as { id: string }).id === RUN_A);
        }
        if (path === "measurement request") expect(readRequests).toHaveBeenCalledWith(RUN_B, ctx.signal);
      } else if (path === "manifest GetObject" || path === "manifest observations sidecar GetObject") {
        await store.putManifest(manifestFor(RUN_B));
        await store.putManifest(manifestFor(RUN_A));
        const target = path === "manifest GetObject" ? stateKeys.manifest : stateKeys.readObservations;
        const get = store.getBytes.bind(store);
        const fault = vi
          .spyOn(store, "getBytes")
          .mockImplementation((key, max, signal) =>
            key === target(store.scope, RUN_B) ? matrixFailure(kind, error, stop) : get(key, max, signal),
          );
        const listing = [RUN_B, RUN_A].map((run_id) => ({ run_id, manifest: true, post: false, started: true }));
        const getManifest = store.getManifest.bind(store);
        const observed = vi.spyOn(store, "getManifest").mockImplementation(async (id, signal) => {
          const record = await getManifest(id, signal);
          if (record?.run_id === RUN_A) independent = true;
          return record;
        });
        const first = await readScanChain(ctx, store, listing, null);
        const failed = first.unread.find(({ run_id }) => run_id === RUN_B);
        if (failed !== undefined)
          h.a.receipts.push(
            failedReadReceipt("selfcheck", { account: HUB, region: HOME_REGION }, "s3:GetObject", failed.error, {
              role: HUB_ROLE_ARN,
            }),
          );
        fault.mockRestore();
        if (kind === "deadline") {
          await readScanChain({ ...ctx, signal: new AbortController().signal }, store, listing, null);
        }
        observed.mockRestore();
      } else {
        c.store = store;
        const {
          rc: _rc,
          schema: _schema,
          ...head
        } = ledgerFor(RUN_B, GENESIS_CHAIN_HASH, {
          started: new Date(ctx.run.clock.now() - 7_200_000).toISOString(),
          finished: new Date(ctx.run.clock.now() - 3_600_000).toISOString(),
        });
        const objects: ListedObject[] = [];
        const sink = (object: ListedObject) => objects.push(object);
        const manifest = manifestFor(RUN_B);
        await store.putSnapshot(
          { schema_version: "1.0", run_id: RUN_B, instance_id: INSTANCE, evidence: [], events: [] },
          sink,
        );
        await store.putManifest(manifest, sink);
        const sealed = objectsListBytes(objects);
        await store.putObjectsList(RUN_B, sealed);
        c.fullHead = RunLedgerRecord.parse(sealRun(head, sealed, null));
        ctx.run.config = {
          ...ctx.run.config,
          config: { ...ctx.run.config.config, scan: { ...ctx.run.config.config.scan, profile: "log" } },
        };
        const read = StateStore.prototype.getBytes;
        const target = `${store.prefix}/tick/`;
        const list = vi.spyOn(StateStore.prototype, "listKeys");
        if (path === "overlay GetObject") {
          list.mockImplementation((prefix) => Promise.resolve({ keys: [`${prefix}cycle.json`], complete: true }));
          vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (this: StateStore, key, max, signal) {
            return key.startsWith(target) ? matrixFailure(kind, error, stop) : read.call(this, key, max, signal);
          });
        } else {
          list.mockImplementation(() => matrixFailure(kind, error, stop));
        }
        expect(await readHeld(ctx, h.a)).toBe(true);
        list.mockRestore();
        if (kind === "deadline") {
          expect(await readHeld({ ...ctx, signal: new AbortController().signal }, h.a)).toBe(false);
        }
        independent =
          c.held?.status === "read" &&
          c.held.receipts.length === manifest.coverage.receipts.length &&
          c.held.run_id === RUN_B;
      }
      const failed = h.a.receipts.find((r) => r.status !== "OK" && r.errors.some((e) => e.code === code));
      if (failed === undefined || h.a.plan === undefined) throw new Error(`Missing receipt for ${path} / ${kind}`);
      if (path === "resident Kubernetes" && kind === "deny") {
        expect(failed.read_observations?.[0]).toMatchObject({
          denial: { permission: "k8s:Connect", role: "system:serviceaccount:wardensec:wardensec" },
        });
      }
      const access = failed.read_observations?.find((o) => o.status !== "absent" && o.denial !== undefined);
      const operations: Readonly<Record<string, string>> = {
        "broker session": "sts:AssumeRole",
        "resident Kubernetes": "k8s:Connect",
        "dead-man": "logs:DescribeMetricFilters",
        "dead-man hub scope": "logs:DescribeMetricFilters",
        "dead-man DescribeAlarms": "cloudwatch:DescribeAlarms",
        "dead-man ListSubscriptionsByTopic": "sns:ListSubscriptionsByTopic",
        "measurement request": "s3:GetObject",
        "measurement ListObjectsV2": "s3:ListObjectsV2",
        "manifest GetObject": "s3:GetObject",
        "manifest observations sidecar GetObject": "s3:GetObject",
        "tick overlay": "s3:ListObjectsV2",
        "overlay GetObject": "s3:GetObject",
      };
      const operation = operations[path];
      if (operation === undefined) throw new Error(`No operation named for ${path}`);
      const permission = operation === "s3:ListObjectsV2" ? "s3:ListBucket" : operation;
      assertMatrixCell({
        receipt: failed,
        code,
        healthy: independent,
        plan: h.a.plan,
        ...(kind === "deny" && permission !== undefined
          ? {
              denial: {
                operation,
                permission,
                role: path === "resident Kubernetes" ? "system:serviceaccount:wardensec:wardensec" : HUB_ROLE_ARN,
              },
            }
          : {}),
      });
      if (kind === "deny") expect(access).toBeDefined();
    } finally {
      h.deadline.dispose();
      h.ctx.clients.destroy();
    }
  },
  60_000,
);
