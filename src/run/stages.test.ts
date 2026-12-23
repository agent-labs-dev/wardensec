import { describe, expect, it, vi } from "vitest";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import { accessDenied, RUN_ID } from "../collectors/aws/__fixtures__/context.js";
import { RateLimiters } from "../collectors/aws/ratelimit.js";
import { assertProjectable } from "../llm/project.js";
import { createObsLogger } from "../log.js";
import { event, ledgerRecord, receipt } from "../model/__fixtures__/samples.js";
import { ConsoleConfig, PolicyFile } from "../model/config.js";
import type { JsonValue } from "../model/index.js";
import type { RunStartTrigger } from "../model/run-request.js";
import { firstDisallowedString } from "../redact/allowlist.js";
import { RULE_TITLES } from "../rules/titles.js";
import { setupOpenSince } from "../selfcheck/console-edge.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import {
  policyDeltaOf,
  projectEvent,
  signalsFromConfig,
  signalsFromEgressProbe,
  signalsFromIssues,
  signalsFromPreflight,
  sinkPinMismatch,
} from "./analyse.js";
import { STEP_NAMES } from "./budgets.js";
import { crdGroupSignal, eventFamilies } from "./collect.js";
import { type Composition, compositionOf, setComposition } from "./composition.js";
import { RUN_ACTIVE_DEADLINE_MS } from "./gate.js";
import { emptyArtifacts, type Stage, type StepContext, ulid } from "./lifecycle.js";
import type { ScopePlan } from "./scope.js";
import {
  buildStages,
  checkBaseline,
  completedRun,
  consoleEdgeReadsAfter,
  coverageOf,
  egressProbeHost,
  JOB_POD_TTL_MS,
  type PodDigest,
  STOPPED_MARKER_READS,
  scannerDigest,
  signalsFromBaselineSkips,
  stoppedRuns,
  verifyDigest,
  ZERO_DIGEST,
} from "./stages.js";

const ACCOUNT = "123456789012";

describe("buildStages", () => {
  it("composes one stage per run step between scope and exit plus the baseline stage", () => {
    const { stages, baseline } = buildStages();
    const expected = STEP_NAMES.filter((s) => s !== "boot" && s !== "scope" && s !== "exit");
    expect(Object.keys(stages).sort()).toEqual([...expected].sort());
    for (const s of Object.values(stages)) expect(typeof s).toBe("function");
    expect(typeof baseline).toBe("function");
  });
});

describe("consoleEdgeReadsAfter (the console edge reads after AWS collection)", () => {
  const EDGE_ACCOUNT = "123456789012";
  const EDGE_REGION = "eu-west-1";
  const edgeConsole = ConsoleConfig.parse({
    edge: {
      alb_arn: `arn:aws:elasticloadbalancing:${EDGE_REGION}:${EDGE_ACCOUNT}:loadbalancer/app/wardensec-example-dev/0123456789abcdef`,
      zone: "wardensec.example.com",
      zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.com", "ns-3.awsdns-03.co.uk", "ns-4.awsdns-04.net"],
      setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
    },
  });

  function harness(console: ConsoleConfig, describeSecret: () => Promise<object>) {
    const clock = new FakeClock();
    const scopes: string[] = [];
    const ctx = {
      run: {
        run_id: RUN_ID,
        clock,
        // the byte budget is the fold's signed policy, read at use.
        config: { config: { console }, policy: PolicyFile.parse({}) },
      },
      deadline: { remaining: () => 60_000 },
      signal: new AbortController().signal,
      log: createObsLogger({ level: "silent" }),
      broker: {
        scope: (account: string, region: string) => {
          scopes.push(`${account}/${region}`);
          return { account, region };
        },
      },
      limits: { budget: () => ({ max: 100, remaining: 100 }) },
      clients: {
        client: () => {
          throw new Error("the test injects the Secrets Manager reads");
        },
      },
    } as unknown as StepContext;
    const a = emptyArtifacts();
    a.plan = { hub_account: EDGE_ACCOUNT, home_region: EDGE_REGION } as unknown as ScopePlan;
    setComposition(a, {
      state: "COMPLETE",
      notes: [],
      limiters: new RateLimiters(clock),
      edge: null,
    } as unknown as Composition);
    const lookupDelegation = vi.fn(async () => ({ status: "answered" as const, servers: ["ns-1.awsdns-01.org"] }));
    const reads = vi.fn(() => ({ describeSecret }));
    const inner: Stage = () => Promise.resolve({ note: "inner" });
    const stage = consoleEdgeReadsAfter(inner, { lookupDelegation, setupSecretReads: reads });
    return { ctx, a, scopes, lookupDelegation, reads, run: () => stage(ctx, a) };
  }

  it("with no alb-cognito edge it reads nothing, adds no receipt and returns the collection's outcome", async () => {
    for (const console of [ConsoleConfig.parse({}), ConsoleConfig.parse({ provider: "alb-cognito" })]) {
      const h = harness(console, () => Promise.resolve({}));
      expect(await h.run()).toEqual({ note: "inner" });
      expect(h.lookupDelegation).toHaveBeenCalledTimes(0);
      expect(h.reads).toHaveBeenCalledTimes(0);
      expect(h.scopes).toEqual([]);
      expect(h.a.receipts).toEqual([]);
      expect(compositionOf(h.a).edge?.receipts ?? []).toEqual([]);
      expect(setupOpenSince(compositionOf(h.a).edge)).toBeNull();
    }
  });

  it("reads the setup secret beside the load balancer and carries its CreatedDate to the board", async () => {
    const created = new Date("2026-09-05T10:04:00Z");
    const h = harness(edgeConsole, () => Promise.resolve({ CreatedDate: created }));
    expect(await h.run()).toEqual({ note: "inner" });
    expect(h.scopes).toEqual([`${EDGE_ACCOUNT}/${EDGE_REGION}`]);
    expect(h.lookupDelegation).toHaveBeenCalledWith("wardensec.example.com", edgeConsole.edge.zone_name_servers);
    expect(h.a.receipts.map((r) => [r.collector, r.status])).toEqual([["secretsmanager", "OK"]]);
    expect(setupOpenSince(compositionOf(h.a).edge)).toBe(created.toISOString());
  });

  it("a refused setup read is a coverage receipt and a PARTIAL collection, and nothing is open on the board", async () => {
    const h = harness(edgeConsole, () => Promise.reject(accessDenied()));
    expect(await h.run()).toEqual({ state: "PARTIAL", note: "inner" });
    expect(h.a.receipts.map((r) => [r.collector, r.status, r.reason])).toEqual([
      ["secretsmanager", "FAILED", "AccessDenied"],
    ]);
    expect(compositionOf(h.a).notes).toEqual(["COLLECT_PARTIAL"]);
    expect(setupOpenSince(compositionOf(h.a).edge)).toBeNull();
  });
});

describe("coverageOf", () => {
  it("counts every control wherever it was recorded: the plan's, the receipts' and the standalone ones", () => {
    const plan = {
      accounts: [{ account: ACCOUNT }],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
      cells: [
        { collector: "kms", account: ACCOUNT, region: "us-east-1", session: "hub" },
        { collector: "iam", account: ACCOUNT, region: "global", session: "hub" },
      ],
      receipts: [{ ...receipt(), controls: [] }],
      controls: [{ control_id: "C7", scope: { account: ACCOUNT }, status: "PASS", observed: 17, expected: ">=17" }],
      org: { mode: "none", accounts: null },
      // coverageOf seals the unwatched places from the plan's known places.
      known_places: { regions: [], clusters: [] },
    } as unknown as ScopePlan;
    const cov = coverageOf(
      plan,
      [{ ...receipt(), region: "us-west-2" }],
      [
        {
          control_id: "C4",
          scope: { account: ACCOUNT, region: "global" },
          status: "NA",
          observed: null,
          expected: null,
        },
      ],
    );
    expect(cov.receipts).toHaveLength(2);
    expect(cov.controls).toEqual({ pass: 2, fail: 0, na: 1 });
    expect(cov.org_mode).toBe("none");
    // The planned set carries the collector that produced no receipt (kms): the coverage denominator never narrows.
    expect(cov.planned_collectors).toEqual(["iam", "kms"]);
  });
});

describe("verifyDigest (digest cross-check)", () => {
  const digest = `sha256:${"b".repeat(64)}`;
  const other = `sha256:${"c".repeat(64)}`;
  const pod = (name: string, d: string): PodDigest => ({
    name,
    reported: 1,
    containers: [{ name: "container", digest: d }],
  });
  it("OK on the baseline's own pod with its digest, SUSPECT on another digest, and one word per way it could not be read", () => {
    const pods = [pod("wardensec-1-abc", digest)];
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, pods)).toBe("OK");
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [pod("wardensec-1-abc", other)])).toBe(
      "SUSPECT",
    );
    // The three ways the comparison is not made are three verdicts, never one word covering all of them.
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-0-zzz" }, pods)).toBe("POD_GONE");
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, null)).toBe("UNREADABLE");
    expect(verifyDigest({ image_digest: ZERO_DIGEST, pod_name: "wardensec-1-abc" }, pods)).toBe("UNSTAMPED");
    // A pod whose scanner container carries no digest is a read that failed, not a pod that left.
    expect(
      verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [
        { name: "wardensec-1-abc", reported: 1, containers: [] },
      ]),
    ).toBe("UNREADABLE");
    // A manifest without pod_name (written before the field) reaches OK through any pod on the digest, never SUSPECT.
    expect(verifyDigest({ image_digest: digest }, pods)).toBe("OK");
    expect(verifyDigest({ image_digest: other }, pods)).toBe("POD_GONE");
  });

  it("reads the scanner container by name: a sidecar first in the status list cannot fabricate SUSPECT", () => {
    const withSidecar: PodDigest = {
      name: "wardensec-1-abc",
      reported: 2,
      containers: [
        { name: "proxy-sidecar", digest: other },
        { name: "container", digest },
      ],
    };
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [withSidecar])).toBe("OK");
    // A single unnamed-otherwise container is the scanner; two containers and neither the scanner is no read.
    const single: PodDigest = { name: "wardensec-1-abc", reported: 1, containers: [{ name: "wardensec", digest }] };
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [single])).toBe("OK");
    const neither: PodDigest = {
      name: "wardensec-1-abc",
      reported: 2,
      containers: [
        { name: "a", digest },
        { name: "b", digest: other },
      ],
    };
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [neither])).toBe("UNREADABLE");
  });

  it("a scanner status dropped for want of a digest beside a retained sidecar is UNREADABLE, never SUSPECT", () => {
    // Two statuses reported, one digest read: the survivor is the sidecar, and taking it for the scanner would
    // contradict the baseline on an image the scanner never ran.
    const dropped: PodDigest = {
      name: "wardensec-1-abc",
      reported: 2,
      containers: [{ name: "proxy-sidecar", digest: other }],
    };
    expect(scannerDigest(dropped)).toBeUndefined();
    expect(verifyDigest({ image_digest: digest, pod_name: "wardensec-1-abc" }, [dropped])).toBe("UNREADABLE");
  });
});

describe("signalsFromBaselineSkips (a run the baseline walk stepped over)", () => {
  const run = (n: number) => `01M${String(n).padStart(23, "0")}`;

  it("raises a self finding for a manifest this install wrote and cannot read, one per generation lost", () => {
    // An image rollback across a schema addition: every manifest the newer image wrote is refused by the older
    // one, so the walk goes back past all of them and computes NEW/RESOLVED against pre-upgrade state — while the
    // digest reads normal. If only `digest_suspect` said anything, this would be silent.
    const signals = signalsFromBaselineSkips(
      [
        { run_id: run(1), reason: "invalid" },
        { run_id: run(2), reason: "invalid" },
        { run_id: run(3), reason: "digest_suspect", state: "COMPLETE" },
      ],
      ACCOUNT,
    );
    expect(signals.map((s) => s.code)).toEqual(["BASELINE_UNREADABLE", "BASELINE_UNREADABLE", "BASELINE_SUSPECT"]);
    expect(signals.map((s) => s.subject)).toEqual([run(1), run(2), run(3)]);
    for (const s of signals) expect(s.account).toBe(ACCOUNT);
  });

  it("says nothing about the ordinary reasons: no manifest, another install's, or a state that is not a baseline", () => {
    const skips = [
      { run_id: run(1), reason: "no_manifest" as const },
      { run_id: run(2), reason: "foreign" as const },
      { run_id: run(3), reason: "state" as const, state: "FAILED" as const },
    ];
    expect(signalsFromBaselineSkips(skips, ACCOUNT)).toEqual([]);
  });

  it("raises RUN_STOPPED for a manifest the ledger never recorded, once: a run set aside before is already reported", () => {
    const skips = [
      { run_id: run(3), reason: "unrecorded" as const },
      { run_id: run(2), reason: "set_aside" as const },
    ];
    expect(signalsFromBaselineSkips(skips, ACCOUNT)).toEqual([
      { code: "RUN_STOPPED", account: ACCOUNT, subject: run(3), facts: { stopped_before: "ledger" } },
    ]);
  });
});

describe("completedRun (whose writes a reader may trust)", () => {
  const run = (n: number) => `01M${String(n).padStart(23, "0")}`;
  it("is false for a run the baseline walk found stopped, and true for anything it did not", () => {
    const baseline = {
      skipped: [
        { run_id: run(4), reason: "no_manifest" as const },
        { run_id: run(3), reason: "unrecorded" as const },
        { run_id: run(2), reason: "set_aside" as const },
        { run_id: run(1), reason: "state" as const, state: "DEGRADED" as const },
      ],
    };
    expect([4, 3, 2].map((n) => completedRun(baseline, run(n)))).toEqual([false, false, false]);
    // A DEGRADED run is not a baseline, but it finished: its writes stand.
    expect(completedRun(baseline, run(1))).toBe(true);
    expect(completedRun(baseline, run(0))).toBe(true);
  });
});

describe("stoppedRuns (a start marker and nothing else)", () => {
  const T = Date.parse("2026-09-10T06:00:00Z");
  const id = (ms: number, n: number) => ulid(ms, new Uint8Array(10).fill(n));
  const own = id(T, 9);
  const head = id(T - 3 * 24 * 3600_000, 1);
  const listing = (runs: { run_id: string; manifest?: boolean }[]) =>
    runs.map((r) => ({ run_id: r.run_id, manifest: r.manifest ?? false, post: false, started: true }));
  const marker = (run_id: string, trigger: RunStartTrigger) => ({
    v: 1 as const,
    run_id,
    instance_id: "wardensec",
    started: new Date(T).toISOString(),
    trigger,
  });
  const storeOf = (markers: Record<string, ReturnType<typeof marker> | Error>) => ({
    getRunStart: (runId: string) => {
      const m = markers[runId];
      return m instanceof Error ? Promise.reject(m) : Promise.resolve(m ?? null);
    },
  });
  const opts = (ownTrigger: RunStartTrigger | undefined) => ({
    own,
    ownTrigger,
    newestRecorded: head,
    now: T,
    log: silentLog,
  });

  it("reports a run that started since the ledger head and left no manifest, with how it was started", async () => {
    const day = id(T - 24 * 3600_000, 2);
    const got = await stoppedRuns(
      storeOf({ [day]: marker(day, "scheduled") }),
      listing([{ run_id: day }]),
      opts("scheduled"),
    );
    expect(got).toEqual([{ run_id: day, trigger: "scheduled" }]);
  });

  it("passes over this run, a run newer than it, a run at or before the ledger head and one with a manifest", async () => {
    const later = id(T + 1000, 3);
    const recorded = id(T - 24 * 3600_000, 4);
    const runs = listing([{ run_id: later }, { run_id: own }, { run_id: recorded, manifest: true }, { run_id: head }]);
    expect(await stoppedRuns(storeOf({}), runs, opts("scheduled"))).toEqual([]);
  });

  it("treats a young run as stopped only when both runs are the scan CronJob's, which Forbid keeps apart", async () => {
    const young = id(T - 60_000, 5);
    const runs = listing([{ run_id: young }]);
    // Two CronJob runs cannot overlap: the young one has stopped.
    expect(await stoppedRuns(storeOf({ [young]: marker(young, "manual") }), runs, opts("scheduled"))).toEqual([
      { run_id: young, trigger: "manual" },
    ]);
    // A hand-made Job on either side is not governed by Forbid: it may still be running, so it is not reported yet.
    expect(await stoppedRuns(storeOf({ [young]: marker(young, "break_glass") }), runs, opts("scheduled"))).toEqual([]);
    expect(await stoppedRuns(storeOf({ [young]: marker(young, "scheduled") }), runs, opts("break_glass"))).toEqual([]);
    // A marker that will not read says nothing about its trigger: in flight until the deadline proves otherwise.
    expect(await stoppedRuns(storeOf({ [young]: new Error("throttled") }), runs, opts("scheduled"))).toEqual([]);
  });

  it("reports any run past the active deadline, whatever started it and whether or not its marker reads", async () => {
    const old = id(T - RUN_ACTIVE_DEADLINE_MS, 6);
    const runs = listing([{ run_id: old }]);
    expect(await stoppedRuns(storeOf({ [old]: marker(old, "break_glass") }), runs, opts("break_glass"))).toEqual([
      { run_id: old, trigger: "break_glass" },
    ]);
    expect(await stoppedRuns(storeOf({ [old]: new Error("throttled") }), runs, opts(undefined))).toEqual([
      { run_id: old },
    ]);
  });

  it("reads no more markers than its budget, and still reports the old runs past it", async () => {
    const olds = Array.from({ length: STOPPED_MARKER_READS + 2 }, (_, i) => id(T - 2 * 3600_000 - i, 7));
    const reads: string[] = [];
    const store = {
      getRunStart: (runId: string) => {
        reads.push(runId);
        return Promise.resolve(null);
      },
    };
    const got = await stoppedRuns(store, listing(olds.map((run_id) => ({ run_id }))), opts("scheduled"));
    expect(got).toHaveLength(olds.length);
    expect(reads).toHaveLength(STOPPED_MARKER_READS);
  });
});

describe("checkBaseline (ledger attestation and explained absence)", () => {
  const record = ledgerRecord();
  const digest = record.image_digest;
  const other = `sha256:${"c".repeat(64)}`;
  const finished = Date.parse(record.finished);
  const manifest = {
    run_id: record.run_id,
    image_digest: digest,
    pod_name: "wardensec-1-abc" as const,
    finished: record.finished,
    report_hash: record.report_hash,
    chain_hash: record.chain_hash,
  };
  const pod = (name: string, d: string): PodDigest => ({
    name,
    reported: 1,
    containers: [{ name: "container", digest: d }],
  });
  const own = "wardensec-2-def";
  // Older run pods still stand and the baseline's own is gone: the pod left inside its window.
  const olderStanding = [pod("wardensec-0-zzz", digest), pod(own, digest)];
  const soon = finished + 3600 * 1000;

  it("a pod running the digest is OK and a pod running another is SUSPECT, whatever the ledger says", () => {
    expect(
      checkBaseline({ manifest, record: null, pods: [pod("wardensec-1-abc", digest)], ownPod: own, now: soon }),
    ).toEqual({ verdict: "OK", signal: null });
    // The ledger vouching for the manifest does not outrank the pod contradiction.
    expect(checkBaseline({ manifest, record, pods: [pod("wardensec-1-abc", other)], ownPod: own, now: soon })).toEqual({
      verdict: "SUSPECT",
      signal: null,
    });
  });

  it("the hash-chained record for the run attests a manifest whose pod is gone or unreadable: no signal", () => {
    expect(checkBaseline({ manifest, record, pods: olderStanding, ownPod: own, now: soon })).toEqual({
      verdict: "OK",
      signal: null,
    });
    expect(checkBaseline({ manifest, record, pods: null, ownPod: own, now: soon })).toEqual({
      verdict: "OK",
      signal: null,
    });
    // The record attests only its own run with the same digest and the same hashes; the zero digest never matches.
    const foreign = { ...record, run_id: "01J9Q9ZZZZZZZZZZZZZZZZZZZZ" as const };
    expect(checkBaseline({ manifest, record: foreign, pods: null, ownPod: own, now: soon }).signal).toBe("UNREADABLE");
    const unstamped = { ...manifest, image_digest: ZERO_DIGEST };
    const zeroRecord = { ...record, image_digest: ZERO_DIGEST };
    expect(checkBaseline({ manifest: unstamped, record: zeroRecord, pods: null, ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "UNSTAMPED",
    });
    // A record that never learned its digest attests nothing about the image and contradicts nothing either.
    expect(checkBaseline({ manifest, record: zeroRecord, pods: null, ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "UNREADABLE",
    });
  });

  // The manifest in the bucket says one thing, the run's own append-only record another: the manifest was
  // rewritten after the fact. That is the contradiction the walk exists for, and no absence can explain it away.
  it("a record for the same run that disagrees with the manifest is SUSPECT, whatever the pods say", () => {
    const otherImage = { ...record, image_digest: other };
    const otherReport = { ...record, report_hash: "f".repeat(64) };
    const otherChain = { ...record, chain_hash: "e".repeat(64) };
    for (const contradicting of [otherImage, otherReport, otherChain]) {
      expect(checkBaseline({ manifest, record: contradicting, pods: null, ownPod: own, now: soon })).toEqual({
        verdict: "SUSPECT",
        signal: null,
      });
      expect(
        checkBaseline({ manifest, record: contradicting, pods: [pod(own, digest)], ownPod: own, now: soon }),
      ).toEqual({ verdict: "SUSPECT", signal: null });
      expect(
        checkBaseline({
          manifest,
          record: contradicting,
          pods: olderStanding,
          ownPod: own,
          now: finished + JOB_POD_TTL_MS,
        }),
      ).toEqual({ verdict: "SUSPECT", signal: null });
    }
    // The pod running the digest proves the image, not the report: a rewritten manifest stays SUSPECT beside it.
    expect(
      checkBaseline({ manifest, record: otherReport, pods: [pod("wardensec-1-abc", digest)], ownPod: own, now: soon }),
    ).toEqual({ verdict: "SUSPECT", signal: null });
  });

  it("an unattested pod that aged out, or a namespace with no run pod but our own, is recorded UNVERIFIED and raises nothing", () => {
    // Past the template's ttlSecondsAfterFinished the cluster removed it; that is not a finding.
    expect(
      checkBaseline({ manifest, record: null, pods: olderStanding, ownPod: own, now: finished + JOB_POD_TTL_MS }),
    ).toEqual({ verdict: "UNVERIFIED", signal: null });
    // The whole history is gone (a replaced node group, a hand-cleared namespace): nothing to compare, nothing owed.
    expect(checkBaseline({ manifest, record: null, pods: [pod(own, digest)], ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: null,
    });
    expect(checkBaseline({ manifest, record: null, pods: [], ownPod: null, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: null,
    });
    // Inside its window, with older run pods still standing, the baseline's own pod was removed by a hand.
    expect(checkBaseline({ manifest, record: null, pods: olderStanding, ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "POD_GONE",
    });
  });

  // The cost of the tick, stated where it is paid. successfulJobsHistoryLimit is 3, and under a tick the CronJob runs
  // every couple of minutes, so a finished run's Job — and the pod that carries its image digest — is recycled within
  // about six minutes rather than the seven days ttlSecondsAfterFinished allows. For a COMPLETE run the verdict still
  // comes out OK through the append-only ledger record; without this clause every run whose ledger record was missing
  // would raise POD_GONE against a pod the cluster had merely housekept.
  //
  // The honest limit: the standing pods are not told apart, so a baseline pod genuinely removed by another hand inside
  // its window now reads as housekeeping once three others stand. The verdict is UNVERIFIED either way; what is lost
  // is the info-level signal that went with it.
  it("reads the CronJob's own history limit as housekeeping, and still names a removal while few pods stand", () => {
    const tickPods = (n: number): PodDigest[] => [
      ...Array.from({ length: n }, (_, i) => pod(`wardensec-tick-${i}`, digest)),
      pod(own, digest),
    ];
    // Two other pods: the limit has not recycled anything, so the baseline's absence is still somebody's doing.
    expect(checkBaseline({ manifest, record: null, pods: tickPods(2), ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "POD_GONE",
    });
    // Three, the successful-history limit: an older Job's pod has necessarily been evicted.
    expect(checkBaseline({ manifest, record: null, pods: tickPods(3), ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: null,
    });
    // And with the ledger record the normal case is still a pass, which is what makes this degradation survivable.
    expect(checkBaseline({ manifest, record, pods: tickPods(3), ownPod: own, now: soon })).toEqual({
      verdict: "OK",
      signal: null,
    });
  });

  // In-cluster the listing always holds the pod asking. A list without it returned nothing about the namespace:
  // I9's suspect zero, not an explained absence.
  it("a pod list that omits this run's own pod is not a read: UNREADABLE, never an explained absence", () => {
    expect(checkBaseline({ manifest, record: null, pods: [], ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "UNREADABLE",
    });
    expect(
      checkBaseline({ manifest, record: null, pods: [pod("wardensec-0-zzz", digest)], ownPod: own, now: soon }),
    ).toEqual({ verdict: "UNVERIFIED", signal: "UNREADABLE" });
    // The attesting record still vouches for the manifest, as it does for any unreadable namespace.
    expect(checkBaseline({ manifest, record, pods: [], ownPod: own, now: soon })).toEqual({
      verdict: "OK",
      signal: null,
    });
  });

  it("an unreadable namespace or an unstamped baseline with no record to vouch is the signal that names its fix", () => {
    expect(checkBaseline({ manifest, record: null, pods: null, ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "UNREADABLE",
    });
    // Unstamped is the manifest's fault before it is the pod list's: the pods cannot help a zero digest.
    const unstamped = { ...manifest, image_digest: ZERO_DIGEST };
    expect(checkBaseline({ manifest: unstamped, record: null, pods: olderStanding, ownPod: own, now: soon })).toEqual({
      verdict: "UNVERIFIED",
      signal: "UNSTAMPED",
    });
  });
});

// This block's subject changed: no install pins a Slack identity, so there is nothing to compare a sink's pin with.
describe("sink pin mismatch", () => {
  const preflight = (slack_pinned: { team_id: string; bot_id: string }) => ({
    ok: true,
    slack_pinned,
    pin_source: "bot" as const,
    llm_enabled: false,
    tiers: { t2: { slug: "v/m", ok: false, codes: ["LLM_TIER_UNROUTABLE"], supported_parameters: [] } },
    codes: ["LLM_KEY_INVALID"],
  });

  // the sink routes no model, so a preflight's tiers and router-key codes (an older sink's) raise nothing.
  it("says nothing for a sink that pins nothing, whatever its preflight says of the retired router", () => {
    expect(sinkPinMismatch({ team_id: "", bot_id: "" })).toBe(false);
    expect(signalsFromPreflight({ preflight: preflight({ team_id: "", bot_id: "" }) }, ACCOUNT)).toEqual([]);
    expect(signalsFromPreflight({ preflight: null }, ACCOUNT)).toEqual([]);
  });

  // A sink that pins a workspace is a sink holding a transport nobody wrote down.
  it("raises SINK_PIN_MISMATCH when the sink pins any workspace or bot", () => {
    for (const pin of [
      { team_id: "T9ZZZ", bot_id: "B9ZZZ" },
      { team_id: "T9ZZZ", bot_id: "" },
      { team_id: "", bot_id: "B9ZZZ" },
    ]) {
      expect(sinkPinMismatch(pin)).toBe(true);
      expect(signalsFromPreflight({ preflight: preflight(pin) }, ACCOUNT)).toEqual([
        { code: "SINK_PIN_MISMATCH", account: ACCOUNT, subject: "slack_bot" },
      ]);
    }
  });
});

describe("egress probe", () => {
  const probe = (result: "connected" | "timeout" | "refused" | "unreachable" | "error") => ({
    egressProbe: {
      host: "sts.us-east-2.amazonaws.com",
      result,
      dropped: result === "timeout" || result === "unreachable",
    },
  });

  it("raises SELF_DRIFT on its own subject when the direct connect was answered, with the host and the answer as facts", () => {
    expect(signalsFromEgressProbe(probe("connected"), ACCOUNT, "us-east-1")).toEqual([
      {
        code: "SELF_DRIFT",
        account: ACCOUNT,
        region: "us-east-1",
        subject: "egress_direct_reachable",
        facts: { probe_host: "sts.us-east-2.amazonaws.com", probe_result: "connected" },
      },
    ]);
    // A reset is an answer from a host the policy says is unreachable.
    expect(signalsFromEgressProbe(probe("refused"), ACCOUNT, "us-east-1")).toHaveLength(1);
  });

  it("raises nothing when the connect was dropped, errored, or never ran", () => {
    for (const r of ["timeout", "unreachable", "error"] as const) {
      expect(signalsFromEgressProbe(probe(r), ACCOUNT, "us-east-1")).toEqual([]);
    }
    expect(signalsFromEgressProbe({ egressProbe: null }, ACCOUNT, "us-east-1")).toEqual([]);
  });

  it("probes a regional STS host that is not the home region's", () => {
    expect(egressProbeHost("us-east-1")).not.toBe("sts.us-east-1.amazonaws.com");
    expect(egressProbeHost("us-east-1")).toMatch(/^sts\.[a-z]{2}-[a-z]+-[0-9]\.amazonaws\.com$/);
    expect(egressProbeHost("us-east-1")).not.toBe(egressProbeHost(egressProbeHost("us-east-1").split(".")[1] ?? ""));
  });
});

describe("crdGroupSignal", () => {
  const scope = { account: ACCOUNT, region: "us-east-1", cluster: "reference-cluster" } as const;
  it("carries a Token-shaped group as the subject and a static fallback for anything else", () => {
    expect(crdGroupSignal({ group: "cert-manager.io", security_relevant: true }, scope)).toEqual({
      code: "CRD_GROUPS_UNREADABLE",
      account: ACCOUNT,
      cluster: "reference-cluster",
      subject: "cert-manager.io",
      security_relevant: true,
    });
    // A served group is a DNS subdomain of up to 253 characters; one longer than a Token never fails the run.
    const long = `${"a".repeat(190)}.example.invalid`;
    expect(crdGroupSignal({ group: long, security_relevant: false }, scope).subject).toBe("crd_group");
    expect(crdGroupSignal({ group: "bad group", security_relevant: false }, scope).subject).toBe("crd_group");
  });
});

describe("eventFamilies", () => {
  it("runs only the families a landed rule watches, and the write sample last", () => {
    const families = eventFamilies(["core"]);
    expect(families.at(-1)).toBe("write_sample");
    expect(families.filter((f) => f === "write_sample")).toHaveLength(1);
  });
});

describe("projectEvent", () => {
  it("projects an event to handles, enums and booleans the outbound allowlist admits", () => {
    const e = event();
    const p = projectEvent({
      ...e,
      invoked_by: "cloudformation.amazonaws.com",
      resources: [{ type: "AWS::IAM::User", arn_h: "0".repeat(32), handle: "res-2" }],
    });
    expect(p.ref).toBe(e.tid);
    expect(p.kind).toBe("ev:key");
    expect(p.attrs).toMatchObject({
      event_name: "CreateAccessKey",
      principal: "user-7",
      read_only: false,
      "resources.0.handle": "res-2",
    });
    expect(p.time_bucket).toBe("2026-09-08T06");
    expect(firstDisallowedString(p as unknown as JsonValue, RULE_TITLES)).toBeNull();
    expect(
      projectEvent({ ...e, event_name: "GetCallerIdentity", invoked_by: "AWS Internal" }).attrs.invoked_by,
    ).toBeUndefined();
    expect(projectEvent({ ...e, event_name: "GetCallerIdentity" }).kind).toBe("ev:write_sample");
  });

  it("drops a service's API version from the event name, so a Lambda or CloudFront event never refuses the payload", () => {
    const e = event();
    for (const [raw, shown] of [
      ["DeleteFunction20150331", "DeleteFunction"],
      ["UpdateFunctionCode20150331v2", "UpdateFunctionCode"],
      ["DeleteEventSourceMapping20150331", "DeleteEventSourceMapping"],
      ["CreateInvalidation2020_05_31", "CreateInvalidation"],
    ] as const) {
      const p = projectEvent({ ...e, event_name: raw });
      expect(p.attrs.event_name).toBe(shown);
      expect(() => assertProjectable({ evidence: [p] } as unknown as JsonValue, RULE_TITLES)).not.toThrow();
    }
    // Anything else is left as written, for the checks to read.
    for (const name of ["CreateAccessKey", "OAuth2Response_GET", "Deploy20150331Now"])
      expect(projectEvent({ ...e, event_name: name }).attrs.event_name).toBe(name);
  });

  it("drops what the payload check would refuse at the attribute, and keeps a dotted AWS error code in a form it admits", () => {
    const e = event();
    const p = projectEvent({
      ...e,
      error_code: "Client.DryRunOperation",
      request: {
        registryId: "123456789012",
        instanceType: "c5.xlarge",
        "policyDocument.sha256": "a".repeat(64),
        dryRun: true,
      },
    });
    expect(p.attrs.error_code).toBe("Client_DryRunOperation");
    expect(p.attrs["request.registryId"]).toBeUndefined();
    expect(p.attrs["request.instanceType"]).toBeUndefined();
    expect(p.attrs["request.policyDocument.sha256"]).toBeUndefined();
    expect(p.attrs["request.dryRun"]).toBe(true);
    expect(() => assertProjectable({ evidence: [p] } as unknown as JsonValue, RULE_TITLES)).not.toThrow();
    // A precise detector's hit stays, so the payload check still refuses the run.
    const keyed = projectEvent({ ...e, request: { accessKeyId: "AKIAEXAMPLE000000001" } });
    expect(keyed.attrs["request.accessKeyId"]).toBe("AKIAEXAMPLE000000001");
    expect(() => assertProjectable({ evidence: [keyed] } as unknown as JsonValue, RULE_TITLES)).toThrow(
      /SECRET_SHAPED_VALUE/,
    );
  });
});

describe("signalsFromIssues", () => {
  it("maps planner issues to V-025 self codes and drops the ones without a code", () => {
    const out = signalsFromIssues(
      [
        { code: "COVERAGE_GAP", account: ACCOUNT, detail: "AssumeRole:AccessDenied" },
        { code: "EXPECTED_PERMISSION_MISSING", account: ACCOUNT, region: "global", actions: ["account:ListRegions"] },
        { code: "ORG_DELEGATION_MISSING", detail: "infra/org/wardensec-org-delegation.json" },
        { code: "PROVISIONAL", account: ACCOUNT, detail: "static" },
        { code: "IDENTITY_MODE_IRSA", account: ACCOUNT },
        { code: "RESIDENT_CLUSTER_UNRESOLVED", account: ACCOUNT },
        { code: "ACCOUNT_NOT_IN_ORG", accounts: ["210987654321"] },
        { code: "ACCOUNT_SUSPENDED", accounts: ["210987654322"] },
      ],
      ACCOUNT,
    );
    expect(out.map((s) => s.code)).toEqual([
      "COVERAGE_GAP",
      "EXPECTED_PERMISSION_MISSING",
      "ORG_DELEGATION_MISSING",
      "COVERAGE_PROVISIONAL",
      "IDENTITY_MODE_IRSA",
      "COVERAGE_GAP",
      "COVERAGE_GAP",
    ]);
    expect(out[0]).toMatchObject({ account: ACCOUNT, subject: "AssumeRole:AccessDenied" });
    expect(out[1]).toMatchObject({ region: "global", subject: "account:ListRegions", facts: { actions_denied: 1 } });
    expect(out[6]).toMatchObject({ account: "210987654321", subject: "not_in_org" });
  });
});

describe("signalsFromConfig", () => {
  const base = {
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"], manager_groups: [] },
    secret: { source: "eso-namespaced" as const },
    kubernetes: { enabled: true },
  } as unknown as Parameters<typeof signalsFromConfig>[0];

  it("raises nothing for service-account managers and a namespaced store", () => {
    expect(signalsFromConfig(base, ACCOUNT)).toEqual([]);
  });

  it("raises ADMISSION_MANAGER_IS_HUMAN once, counting the human managers and naming none", () => {
    const out = signalsFromConfig(
      {
        ...base,
        admission: { managers: ["alice@corp", "alice@corp", "oidc:bob", base.admission.managers[0]] },
      } as typeof base,
      ACCOUNT,
    );
    expect(out).toEqual([
      {
        code: "ADMISSION_MANAGER_IS_HUMAN",
        account: ACCOUNT,
        subject: "admission_managers",
        facts: { human_managers: 2 },
      },
    ]);
    expect(JSON.stringify(out)).not.toContain("alice");
  });

  it("raises SECRET_STORE_SHARED for a cluster-scoped secret store", () => {
    const out = signalsFromConfig({ ...base, secret: { source: "eso-cluster" } } as typeof base, ACCOUNT);
    expect(out).toEqual([{ code: "SECRET_STORE_SHARED", account: ACCOUNT, subject: "eso_cluster" }]);
  });

  it("raises neither when the install watches no cluster", () => {
    const off = {
      ...base,
      admission: { managers: ["alice@corp"] },
      secret: { source: "eso-cluster" },
      kubernetes: { enabled: false },
    } as typeof base;
    expect(signalsFromConfig(off, ACCOUNT)).toEqual([]);
  });
});

describe("policyDeltaOf", () => {
  const hashes = { config_hash: "a".repeat(64), suppressions_hash: "b".repeat(64), allowlists_hash: "c".repeat(64) };
  const engine = {
    config_changed: false,
    suppressions: { added: 0, removed: 0, changed: 0 },
    allowlists: { added: 0, removed: 0, changed: 0 },
    demotes_critical: false,
  };

  it("is the engine's summary without a baseline and reports a moved hash as one changed entry", () => {
    expect(policyDeltaOf(hashes, null, engine)).toEqual(engine);
    expect(policyDeltaOf(hashes, hashes, engine)).toEqual(engine);
    const moved = policyDeltaOf(
      hashes,
      { ...hashes, config_hash: "d".repeat(64), suppressions_hash: "e".repeat(64) },
      engine,
    );
    expect(moved).toEqual({
      ...engine,
      config_changed: true,
      suppressions: { added: 0, removed: 0, changed: 1 },
    });
  });
});
