import { gunzipSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { identityOf } from "../advisories/format.js";
import { CallBudget } from "../aws/ratelimit.js";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import { VirtualClock } from "../collectors/aws/__fixtures__/virtual-clock.js";
import { RateLimiters } from "../collectors/aws/ratelimit.js";
import { budgetTruncations } from "../collectors/budget.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import type { Finding } from "../model/finding.js";
import { stateKeys } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { HandleTable, withRekey } from "../normalise/handles.js";
import { readVulnView } from "../vulns/read.js";
import { buildReceipts } from "../vulns/receipts.js";
import { cellViews } from "../vulns/view-build.js";
import { T0 } from "./__fixtures__/estate.js";
import { runDays } from "./__fixtures__/run-days.js";
import { closeCollection, closeCollectors } from "./composition.js";
import { podDigests, sweepVulnSources } from "./vuln-sources.js";

// The sweep's own time, on a clock that moves only while a call is waiting: AWS answers as slowly as the test says.

const ACCOUNT = "123456789012";
const START = Date.parse("2026-12-24T06:00:00Z");
const READING_MS = 90_000;

type Answer = (call: string, region: string, input: Record<string, unknown>) => { ms: number; out?: object };
// Inspector is off, so nothing but its status is read from it.
const INSPECTOR_OFF = { accounts: [{ accountId: ACCOUNT, state: { status: "DISABLED" } }] };

/** What a sweep reads of its run and its composition, on the given clock. */
function worldOn(clock: VirtualClock | FakeClock) {
  const config = loadConfig({ paths: makeEstate({ modelsLock: null, sinkSecrets: null }), env: {}, needs: NEEDS_RUN });
  const budgets = new Map<string, CallBudget>();
  const budget = (account: string) => {
    const b = budgets.get(account) ?? new CallBudget(config.policy.budget.api_calls_per_account);
    budgets.set(account, b);
    return b;
  };
  const ctx = {
    run: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", clock, config },
    broker: { scope: () => ({}) },
    limits: { budget },
    log: createObsLogger({ level: "silent" }),
    clients: {},
    signal: new AbortController().signal,
  };
  const composition = {
    evidence: [],
    events: [],
    limiters: new RateLimiters(clock),
    keyed: (s: string) => s,
    handles: { expand: () => undefined },
  };
  return { config, ctx, composition };
}

async function sweep(
  plan: Readonly<Record<string, readonly string[]>>,
  answer: Answer,
  pods?: ReturnType<typeof podDigests>,
) {
  const clock = new VirtualClock(START);
  const { config, ctx, composition } = worldOn(clock);
  // The Regions with a call in the air, and the most there were at once.
  const waiting = new Map<string, number>();
  let atOnce = 0;
  const client = (account: string, region: string) => ({
    send: async ({ constructor: { name }, input }: { constructor: { name: string }; input: never }) => {
      const { ms, out } = answer(name, region, input);
      const place = `${account}/${region}`;
      waiting.set(place, (waiting.get(place) ?? 0) + 1);
      atOnce = Math.max(atOnce, [...waiting.values()].filter((n) => n > 0).length);
      await clock.sleep(ms);
      waiting.set(place, (waiting.get(place) ?? 1) - 1);
      return out ?? (name === "BatchGetAccountStatusCommand" ? INSPECTOR_OFF : {});
    },
  });
  const read = await clock.drive(
    sweepVulnSources(ctx as never, composition as never, { regions_by_account: plan } as never, {
      clients: new Proxy({}, { get: () => client }) as never,
      deadline_ms: START + READING_MS,
      ...(pods === undefined ? {} : { pods }),
    }),
  );
  return { read, seconds: (clock.now() - START) / 1000, atOnce, config };
}

const regionOf = (r: { scope: object }) => ("region" in r.scope ? String(r.scope.region) : "");

it("a task read that answers after the close adds nothing to the key rotation map the later steps read", async () => {
  const REGION = "eu-west-1";
  const { ctx, composition } = worldOn(new FakeClock(START));
  const hash = (key: string) => (v: string) => sha256Hex(`${key}|${v}`).slice(0, 32);
  const { detach, ...rotating } = withRekey(hash("new"), hash("old"));
  const c = {
    ...composition,
    ...rotating,
    detachRekey: detach,
    rejected: [],
    eventScopes: [],
    signals: [],
    ec2: {},
    trails: {},
    trailBuckets: {},
    platforms: [],
    platformEids: new Map(),
    vulnSources: { rds: [], data: [], eks: [] },
    continuous: new Set<string>(),
  };
  const cluster = `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/prod`;
  const taskArn = `arn:aws:ecs:${REGION}:${ACCOUNT}:task/prod/${"a".repeat(32)}`;
  let asked = (): void => undefined;
  const describing = new Promise<void>((resolve) => {
    asked = resolve;
  });
  let answer = (_: object): void => undefined;
  const held = new Promise<object>((resolve) => {
    answer = resolve;
  });
  const client = {
    send: ({ constructor: { name } }: { constructor: { name: string } }) => {
      if (name === "ListClustersCommand") return Promise.resolve({ clusterArns: [cluster] });
      if (name === "ListTasksCommand") return Promise.resolve({ taskArns: [taskArn] });
      if (name === "DescribeTasksCommand") {
        asked();
        return held;
      }
      return Promise.resolve(name === "BatchGetAccountStatusCommand" ? INSPECTOR_OFF : {});
    },
  };
  closeCollectors(c as never);
  const plan = { regions_by_account: { [ACCOUNT]: [REGION] } };
  const read = sweepVulnSources(ctx as never, c as never, plan as never, {
    clients: new Proxy({}, { get: () => () => client }) as never,
    deadline_ms: START + READING_MS,
  });
  const ended = read.then(
    () => "read",
    (e: Error) => e.name,
  );
  await describing;
  closeCollection(c as never);
  const later = c.rekey;
  answer({
    tasks: [
      {
        taskArn,
        clusterArn: cluster,
        lastStatus: "RUNNING",
        createdAt: new Date(START),
        taskDefinitionArn: `arn:aws:ecs:${REGION}:${ACCOUNT}:task-definition/api:1`,
        overrides: { taskRoleArn: `arn:aws:iam::${ACCOUNT}:role/api` },
        containers: [{ image: "registry.example/api:1", imageDigest: `sha256:${"b".repeat(64)}` }],
      },
    ],
  });
  const how = await ended;
  expect(c.rekey).toBe(later);
  expect([...later.keys()]).toEqual([]);
  expect(how).toBe("AbortError");
});

it.each(["the step's abort", "the close of recording"])("asks AWS for nothing more after %s", async (ended) => {
  const REGIONS = ["eu-west-1", "eu-west-2", "eu-west-3", "us-east-1", "us-east-2", "us-west-1", "us-west-2"];
  const { ctx, composition } = worldOn(new FakeClock(START));
  const step = new AbortController();
  const c = { ...composition, rejected: [], eventScopes: [], signals: [], ec2: {}, trails: {}, trailBuckets: {} };
  const open = { ...c, platforms: [], platformEids: new Map(), vulnSources: { rds: [], data: [], eks: [] } };
  const recording = { ...open, continuous: new Set<string>(), detachRekey: () => ({}) };
  let release = (): void => undefined;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let asked = (): void => undefined;
  const describing = new Promise<void>((resolve) => {
    asked = resolve;
  });
  let over = false;
  const late: string[] = [];
  const signals: (AbortSignal | undefined)[] = [];
  const client = (_: string, region: string) => ({
    send: async ({ constructor: { name } }: object, options?: { abortSignal?: AbortSignal }) => {
      if (over) late.push(name);
      const cluster = `arn:aws:ecs:${region}:${ACCOUNT}:cluster/prod`;
      if (name === "ListClustersCommand") return { clusterArns: [cluster] };
      if (name === "ListTasksCommand")
        return { taskArns: [`arn:aws:ecs:${region}:${ACCOUNT}:task/prod/${"a".repeat(32)}`] };
      if (name === "DescribeTasksCommand") {
        signals.push(options?.abortSignal);
        asked();
        await held;
      }
      return name === "BatchGetAccountStatusCommand" ? INSPECTOR_OFF : {};
    },
  });
  const read = sweepVulnSources(
    { ...ctx, signal: step.signal } as never,
    recording as never,
    { regions_by_account: { [ACCOUNT]: REGIONS } } as never,
    { clients: new Proxy({}, { get: () => client }) as never, deadline_ms: START + READING_MS },
  );
  const settled = read.then(
    (r) => r.receipts.every((x) => x.read_complete),
    (e: Error) => e.name,
  );
  await describing;
  over = true;
  if (ended === "the step's abort") step.abort();
  else closeCollection(recording as never);
  release();
  expect(await settled).toBe(ended === "the step's abort" ? false : "AbortError");
  expect(late).toEqual([]);
  expect(signals.length).toBeGreaterThan(0);
  expect(signals.every((s) => s?.aborted)).toBe(true);
});

it("ends a task read still out at the reading time, and leaves the step its time to match", async () => {
  const REGION = "eu-west-1";
  const step = new AbortController();
  vi.useFakeTimers();
  try {
    const { ctx, composition } = worldOn(new FakeClock(START));
    let given: AbortSignal | undefined;
    const client = {
      send: ({ constructor: { name } }: object, options?: { abortSignal?: AbortSignal }) => {
        if (name === "ListClustersCommand")
          return Promise.resolve({ clusterArns: [`arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/prod`] });
        if (name === "ListTasksCommand")
          return Promise.resolve({ taskArns: [`arn:aws:ecs:${REGION}:${ACCOUNT}:task/prod/${"a".repeat(32)}`] });
        if (name !== "DescribeTasksCommand")
          return Promise.resolve(name === "BatchGetAccountStatusCommand" ? INSPECTOR_OFF : {});
        given = options?.abortSignal;
        return new Promise((_, reject) => {
          given?.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
        });
      },
    };
    const plan = { regions_by_account: { [ACCOUNT]: [REGION] } };
    let receipts: { source: string; state: string }[] | undefined;
    const read = sweepVulnSources({ ...ctx, signal: step.signal } as never, composition as never, plan as never, {
      clients: new Proxy({}, { get: () => () => client }) as never,
      deadline_ms: START + 125,
    }).then((r) => {
      receipts = r.receipts;
    });
    await vi.advanceTimersByTimeAsync(124);
    expect(given?.aborted).toBe(false);
    expect(receipts).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(given?.aborted).toBe(true);
    await read;
    expect(receipts?.find((r) => r.source === "images")?.state).toBe("budget");
    expect(step.signal.aborted).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

describe("the time the sources take", () => {
  // Seconds a Region's first call takes. The slowest come last by name, as they do in a home account.
  const SECONDS: Readonly<Record<string, number>> = {
    "ap-northeast-1": 6,
    "ap-northeast-2": 6,
    "ap-northeast-3": 6,
    "ap-south-1": 8,
    "ap-southeast-1": 8,
    "ap-southeast-2": 7,
    "ca-central-1": 2,
    "eu-central-1": 3,
    "eu-north-1": 4,
    "eu-west-1": 3,
    "eu-west-2": 3,
    "eu-west-3": 3,
    "sa-east-1": 4,
    "us-east-1": 5,
    "us-east-2": 4,
    "us-west-1": 8,
    "us-west-2": 14,
  };
  const REGIONS = Object.keys(SECONDS);

  it("reads the Regions of one account side by side, as many as the policy allows, and answers in the plan's order", async () => {
    const { read, seconds, atOnce, config } = await sweep({ [ACCOUNT]: [...REGIONS].reverse() }, (call, region) => ({
      ms: call === "ListClustersCommand" ? (SECONDS[region] ?? 0) * 1000 : 0,
    }));
    // One after the other they take 94 s, more than the reading may use.
    expect(Object.values(SECONDS).reduce((a, b) => a + b, 0) * 1000).toBeGreaterThan(READING_MS);
    expect(seconds).toBeLessThan(READING_MS / 2000);
    expect(atOnce).toBe(config.policy.budget.region_concurrency);
    expect(read.scopes).toEqual({ read: 17, unread: 0 });
    expect(read.images.map((s) => s.region)).toEqual(REGIONS);
    expect([...new Set(read.receipts.map(regionOf))]).toEqual(REGIONS);
    expect(read.receipts.every((r) => r.read_complete)).toBe(true);
    expect(read.cut).toEqual([]);
  });

  it("bounds the Regions read at once over every account", async () => {
    const accounts = Array.from({ length: 12 }, (_, i) => String(i + 1).padStart(12, "0"));
    const { read, atOnce } = await sweep(Object.fromEntries(accounts.map((a) => [a, REGIONS])), () => ({ ms: 10 }));
    expect(atOnce).toBeGreaterThan(4);
    expect(atOnce).toBeLessThanOrEqual(32);
    expect(read.scopes.read).toBe(12 * 17);
    expect(read.cut).toEqual([]);
  });

  /** Pods that run `count` images, 50 to a controller, as the cluster's records hold them. */
  const podsRunning = (count: number, hex: (n: number) => string, ref: (n: number) => string) => {
    const handles = new HandleTable();
    const records = Array.from({ length: Math.ceil(count / 50) }, (_, g) => {
      const mine = Array.from({ length: Math.min(50, count - g * 50) }, (_, i) => g * 50 + i);
      return {
        eid: `e/${String(g).padStart(12, "0")}`,
        kind: "k8s.pod",
        source: { account: ACCOUNT, region: "us-east-1", cluster: "main" },
        material: { running_digest_ids: mine.map(hex) },
        volatile: { running_digests: mine.map((n) => ({ digest: hex(n), pods: 1, nodes: 1 })) },
        untrusted: Object.fromEntries(
          mine.map((n, i) => [`volatile.running_digests[${i}].image`, handles.string(ref(n))]),
        ),
      };
    });
    return podDigests(records as never, handles);
  };

  it.each(["ECS tasks", "cluster pods"])(
    "finishes 17 Regions with 1,500 images %s run inside the reading time",
    async (by) => {
      const IMAGES = 1_500;
      const hex = (n: number) => `sha256:${n.toString(16).padStart(64, "0")}`;
      const cluster = `arn:aws:ecs:us-east-1:${ACCOUNT}:cluster/web`;
      const arn = (n: number) => `arn:aws:ecs:us-east-1:${ACCOUNT}:task/web/${n.toString(16).padStart(32, "0")}`;
      const repo = (n: number) => `team/payments/app-${n % 150}`;
      const registry = `${ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com`;
      // By tag and by digest: the second is longer than the side table keeps.
      const pods = podsRunning(IMAGES, hex, (n) => `${registry}/${repo(n)}${n % 2 === 0 ? ":1" : `@${hex(n)}`}`);
      const listed: string[] = [];
      const { read, seconds } = await sweep(
        { [ACCOUNT]: REGIONS },
        (call, region, input) => {
          if (region !== "us-east-1") return { ms: 60 };
          const from = Number(input.nextToken ?? "0");
          const page = (n: number, total: number) => ({
            ids: Array.from({ length: Math.min(n, total - from) }, (_, i) => from + i),
            next: from + n < total ? { nextToken: String(from + n) } : {},
          });
          const answer = (): object | undefined => {
            switch (call) {
              case "ListClustersCommand":
                return { clusterArns: by === "ECS tasks" ? [cluster] : [] };
              case "ListTasksCommand": {
                const p = page(100, IMAGES);
                return { taskArns: p.ids.map(arn), ...p.next };
              }
              case "DescribeTasksCommand":
                return {
                  tasks: (input.tasks as string[]).map((taskArn) => {
                    const n = Number.parseInt(taskArn.split("/")[2] ?? "", 16);
                    return {
                      taskArn,
                      clusterArn: cluster,
                      lastStatus: "RUNNING",
                      containers: [{ image: `${registry}/${repo(n)}:1`, imageDigest: hex(n) }],
                    };
                  }),
                };
              case "GetRegistryScanningConfigurationCommand":
                return { scanningConfiguration: { scanType: "BASIC" } };
              case "DescribeRepositoriesCommand": {
                const p = page(100, 150);
                return {
                  repositories: p.ids.map((n) => ({ repositoryName: repo(n), registryId: ACCOUNT })),
                  ...p.next,
                };
              }
              case "DescribeImagesCommand": {
                const asked = input.imageIds as { imageDigest: string }[] | undefined;
                listed.push(asked === undefined ? "whole repository" : "running images");
                return {
                  imageDetails: (asked ?? []).map(({ imageDigest }) => ({
                    registryId: ACCOUNT,
                    repositoryName: input.repositoryName,
                    imageDigest,
                  })),
                };
              }
              case "DescribeImageScanFindingsCommand":
                return {
                  imageScanStatus: { status: "COMPLETE" },
                  imageScanFindings: {
                    findings: [
                      {
                        name: "CVE-2026-3003",
                        severity: "HIGH",
                        attributes: [
                          { key: "package_name", value: "openssl" },
                          { key: "package_version", value: "3.0.2" },
                        ],
                      },
                    ],
                  },
                };
              default:
                return undefined;
            }
          };
          const out = answer();
          return { ms: 60, ...(out === undefined ? {} : { out }) };
        },
        by === "ECS tasks" ? undefined : pods,
      );
      expect(seconds).toBeLessThan(READING_MS / 1000);
      const images = read.images.find((s) => s.region === "us-east-1")?.rows ?? [];
      expect(images.filter((i) => i.running_in.length > 0)).toHaveLength(IMAGES);
      // Every one was asked for by its digest and its findings read, before any repository was listed whole.
      expect(images.filter((i) => i.scan_status === "COMPLETE")).toHaveLength(IMAGES);
      expect(listed.lastIndexOf("running images")).toBeLessThan(listed.indexOf("whole repository"));
      expect(read.receipts.find((r) => r.source === "ecr" && regionOf(r) === "us-east-1")?.gaps).toEqual(
        // The answers name no distribution, which is its own gap; none is a budget.
        expect.not.arrayContaining([expect.objectContaining({ reason: "budget" })]),
      );
      expect(read.cut).toEqual([]);
    },
  );
});

describe("a read a limit cut is told", () => {
  const SLOW = (cut: string): Answer => {
    const repositories = Array.from({ length: 900 }, (_, i) => ({
      repositoryName: `team/app-${i}`,
      registryId: ACCOUNT,
    }));
    return (call, region) => ({
      ms: region === cut ? 1000 : 1,
      ...(call === "DescribeRepositoriesCommand" && region === cut ? { out: { repositories } } : {}),
    });
  };

  it("stops at the reading time, and the receipt, the cell and the signal name the Region and no other", async () => {
    const { read, seconds } = await sweep({ [ACCOUNT]: ["eu-west-1", "us-east-1"] }, SLOW("eu-west-1"));
    // The rest of the step stays with the match.
    expect(seconds).toBeLessThanOrEqual(READING_MS / 1000 + 1);
    expect(read.receipts.find((r) => r.source === "ecr" && regionOf(r) === "eu-west-1")).toMatchObject({
      state: "budget",
      read_complete: false,
    });
    expect(read.cut).toHaveLength(1);
    expect(read.cut[0]).toMatchObject({
      collector: "inspector2",
      region: "eu-west-1",
      status: "PARTIAL",
      reason: "BudgetExhausted",
    });
    expect(budgetTruncations(read.cut)).toMatchObject([
      { code: "SCAN_BUDGET_TRUNCATED", account: ACCOUNT, region: "eu-west-1", subject: "scan.software_read" },
    ]);
    const cells = cellViews(
      buildReceipts({
        run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as never,
        entries: read.receipts,
        watermark: { feed_seq: null, head_sha256: null, delegation_serial: null, baseline_release: null },
        keyed: ((s: string) => s) as never,
      }),
    );
    // What came after the images found the time over, and says so too.
    const cut = cells.filter((c) => c.status !== "OK" && c.status !== "SKIPPED");
    expect(cut.map((c) => [c.cell, c.region, c.status])).toEqual([
      ["vuln.beanstalk", "eu-west-1", "CAPPED"],
      ["vuln.ecr", "eu-west-1", "CAPPED"],
      ["vuln.lambda", "eu-west-1", "CAPPED"],
    ]);
  });

  it("says so for the tasks too, when the time is over before the first cluster is listed", async () => {
    const { read } = await sweep({ [ACCOUNT]: ["eu-west-1"] }, (call) => ({
      ms: call === "ListClustersCommand" ? READING_MS : 0,
      ...(call === "ListClustersCommand" ? { out: { clusterArns: ["arn:aws:ecs:eu-west-1:1:cluster/a"] } } : {}),
    }));
    expect(read.receipts.find((r) => r.source === "images")).toMatchObject({ state: "budget" });
    expect(read.cut[0]?.errors.map((e) => e.api)).toEqual(
      expect.arrayContaining(["ecs:DescribeTasks", "ecr:DescribeImages"]),
    );
  });

  it("leaves time to the Regions behind one that never ends", async () => {
    const regions = ["ap-south-1", "eu-west-1", "eu-west-2", "eu-west-3", "us-east-1", "us-east-2"];
    const { read } = await sweep({ [ACCOUNT]: regions }, (call, region) =>
      regions.indexOf(region) < 4 && call === "ListClustersCommand"
        ? { ms: 5_000, out: { clusterArns: [], nextToken: "more" } }
        : { ms: 100 },
    );
    expect(read.cut.map((r) => r.region)).toEqual(regions.slice(0, 4));
    expect(read.receipts.filter((r) => regions.indexOf(regionOf(r)) >= 4).every((r) => r.read_complete)).toBe(true);
  });
});

describe("a cut read in the run", () => {
  const FEED = () =>
    bucket({
      shards: {
        "osv-npm": [
          {
            identity: identityOf({ purl: "pkg:npm/left-pad" }),
            advisory: advisory({
              id: "CVE-2026-2002",
              affects: [
                {
                  target: { purl: "pkg:npm/left-pad" },
                  ranges: [{ introduced: "0", fixed: "1.3.1" }],
                  fixed_sources: ["osv"],
                },
              ],
            }),
          },
        ],
      },
      issued: new Date(T0 - 600_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });

  it("is not COMPLETE and not 100 percent: the finding names the Region, and V-046 there is not observed", async () => {
    const vulnNpm = { name: "left-pad", version: "1.3.0" };
    const whole = (await runDays(FEED, undefined, 1, { scenario: { vulnNpm, vulnDepth: {} } })).out[0];
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(FEED, undefined, 1, {
      scenario: { vulnNpm, vulnDepth: { budgetSpentIn: "us-west-2" } } as never,
    });
    const day = out[0];
    if (day === undefined || whole === undefined) throw new Error("one run each");
    const cutOf = (m: typeof day.manifest) => m.coverage.receipts.filter((r) => r.collector === "inspector2");
    expect(cutOf(whole.manifest)).toEqual([]);
    expect(cutOf(day.manifest)).toMatchObject([{ region: "us-west-2", status: "PARTIAL", reason: "BudgetExhausted" }]);
    expect(day.manifest.state).toBe("PARTIAL");
    expect(day.ledger.obs?.coverage_pct).toBeLessThan(100);
    expect(day.ledger.obs?.receipts_wanted).toBe((whole.ledger.obs?.receipts_wanted ?? 0) + 1);
    expect(day.ledger.obs?.receipts_ok).toBe(whole.ledger.obs?.receipts_ok);
    const board = gunzipSync(b.objects.get(stateKeys.findings(instance as never, day.run_id as never)) as Buffer);
    const truncated = (JSON.parse(board.toString("utf8")) as { findings: Finding[] }).findings.filter(
      (f) => f.facts.code === "SCAN_BUDGET_TRUNCATED",
    );
    expect(truncated).toHaveLength(1);
    expect(JSON.stringify(truncated)).toContain("us-west-2");
    expect(JSON.stringify(truncated)).toContain("scan.software_read");
    const reader = {
      getJson: (schema: { parse: (v: unknown) => unknown }, key: string) =>
        Promise.resolve(b.objects.has(key) ? schema.parse(b.getJson(key)) : null),
    } as never;
    const view = await readVulnView(reader, instance as never, day.run_id as never);
    if (!view.read) throw new Error("the view reads");
    expect(view.value.view.cells.find((c) => c.cell === "vuln.ecr" && c.region === "us-west-2")?.status).toBe("CAPPED");
    // The match elsewhere still stands.
    expect(view.value.view.items.map((i) => i.match.advisory)).toContain("CVE-2026-2002");
    const check = (r: typeof day) =>
      r.rules.rules.find((x) => x.rule === "V-046")?.checks.find((x) => x.id === "PACKAGE_VULNERABLE");
    expect(check(whole)).toMatchObject({ outcome: "ran", unobserved_scopes: 0 });
    expect(check(day)).toMatchObject({ outcome: "unobserved", unobserved_scopes: 1 });
    expect(b.objects.has(stateKeys.manifest(instance as never, day.run_id as never))).toBe(true);
  }, 180_000);
});
