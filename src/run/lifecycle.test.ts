import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { Writable } from "node:stream";
import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import { EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { ProjectionRejected } from "../llm/project.js";
import { createObsLogger } from "../log.js";
import { MINIMAL_CONFIG_YAML, receipt } from "../model/__fixtures__/samples.js";
import { decodeHmacKey } from "../model/config.js";
import { ConfigInvalidError, UsageError } from "../model/errors.js";
import { RunId } from "../model/primitives.js";
import { setUntrustedKey, untrustedDigest } from "../obs/untrusted.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { DETAIL_DEADLINE_MS, OptionalWrites, optionalWrite } from "../state/optional-details.js";
import { StateStore } from "../state/s3.js";
import { idleBaseline, testStages } from "./__fixtures__/stages.js";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";
import { FULL_SCAN_COLLECT_WALL_MS, STEP_NAMES, STEP_WALL_MS } from "./budgets.js";
import {
  CANARY_NONCES,
  deployedStageSeams,
  emptyArtifacts,
  makeRunCommand,
  type RunOptions,
  type RunResult,
  type RunStages,
  resolveHomeRegion,
  runCommand,
  runLifecycle,
  type Stage,
  ulid,
} from "./lifecycle.js";
import { STATIC_REGIONS } from "./scope.js";
import { memoryCadenceStore, TICK_PERIOD_MS, type TickCall } from "./tick.js";
import type { TickWorkResult } from "./tick-work.js";

const HUB = "123456789012";
const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/eks-reference-wardensec-abc123`;
const ISSUER = "https://oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE";
const ENV = { AWS_REGION: "us-west-2", AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" };

const sts = mockClient(STSClient);
const orgs = mockClient(OrganizationsClient);
const account = mockClient(AccountClient);
const eks = mockClient(EKSClient);

const SINGLE_ACCOUNT = `${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "${HUB}"\n`;

function estate(configYaml = SINGLE_ACCOUNT, namespace = "wardensec") {
  const paths = makeEstate({ config: configYaml, namespace });
  const payload = Buffer.from(JSON.stringify({ iss: ISSUER })).toString("base64url");
  writeFileSync(join(dirname(paths.namespaceFile), "token"), `eyJhbGciOiJSUzI1NiJ9.${payload}.sig`);
  return paths;
}

function logger() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _enc, cb) {
      lines.push(String(chunk));
      cb();
    },
  });
  return {
    log: createObsLogger({ level: "debug", destination }),
    records: () => lines.map((l) => JSON.parse(l) as Record<string, unknown>),
  };
}

function okStages(calls: string[], overrides: Partial<RunStages> = {}): RunStages {
  const ok =
    (name: string): Stage =>
    () => {
      calls.push(name);
      return Promise.resolve({});
    };
  const base = Object.fromEntries((Object.keys(testStages()) as (keyof RunStages)[]).map((k) => [k, ok(k)])) as Record<
    keyof RunStages,
    Stage
  >;
  return { ...base, ...overrides };
}

function estateMocks() {
  orgs
    .on(DescribeOrganizationCommand)
    .rejects(Object.assign(new Error("standalone"), { name: "AWSOrganizationsNotInUseException" }));
  sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN });
  account.on(ListRegionsCommand).resolves({
    Regions: STATIC_REGIONS.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })),
  });
  eks.on(ListClustersCommand).resolves({ clusters: [] });
}

beforeEach(() => {
  sts.reset();
  orgs.reset();
  account.reset();
  eks.reset();
  estateMocks();
});
afterEach(() => {
  vi.useRealTimers();
});

// The fingerprint key is module state. Each case below leaves a fresh random key behind, as a process starts with.
describe("the fingerprint key for Untrusted log fields", () => {
  afterEach(() => {
    setUntrustedKey(randomBytes(32));
  });

  it("is installed at boot, so a logged hash matches the same text under the install's key in any run", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const b64 = config.secrets?.fingerprint_hmac_key;
    if (b64 === undefined) throw new Error("the fixture estate carries a fingerprint key");
    const key = decodeHmacKey(b64);
    // Another key stands in before boot, as a fresh process's random key does.
    setUntrustedKey(randomBytes(32));
    const { log, records } = logger();
    const calls: string[] = [];
    await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      stages: okStages(calls, { collect_aws: () => Promise.resolve({ state: "PARTIAL", note: "Throttled" }) }),
      baseline: () => Promise.resolve({}),
    });
    const summary = records().find((r) => r.msg === "run.summary");
    const steps = ((summary?.summary as { steps?: unknown } | undefined)?.steps ?? []) as {
      name: string;
      note: { h: string; len: number } | null;
    }[];
    const note = steps.find((s) => s.name === "collect_aws")?.note;
    expect(note).toEqual({ h: untrustedDigest(key, "Throttled"), len: 9, class: "ascii" });
    // And not under any other key: the stand-in key would give another hash.
    expect(note?.h).not.toBe(untrustedDigest(randomBytes(32), "Throttled"));
  });
});

describe("why a scan was not complete, in its own log", () => {
  it("names the product's code on the step, and AWS's code and call for the scope it could not read", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const { log, records } = logger();
    await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      stages: okStages([], {
        collect_aws: (_ctx, artifacts) => {
          artifacts.receipts.push({
            ...receipt(),
            collector: "ec2",
            region: "eu-west-1" as never,
            status: "FAILED",
            reason: "AccessDenied",
            errors: [{ api: "ec2:DescribeInstances", code: "UnauthorizedOperation", count: 2 }],
          });
          return Promise.resolve({ state: "PARTIAL", note: "COLLECT_PARTIAL" });
        },
      }),
      baseline: () => Promise.resolve({}),
    });
    const lines = records();
    const summary = lines.find((r) => r.msg === "run.summary")?.summary as { steps: { name: string; note: unknown }[] };
    expect(summary.steps.find((s) => s.name === "collect_aws")?.note).toBe("COLLECT_PARTIAL");
    expect(lines.filter((r) => r.msg === "collect.api.failed")).toMatchObject([
      { level: "warn", region: "eu-west-1", code: "UnauthorizedOperation", apis: ["ec2:DescribeInstances"], count: 2 },
    ]);
  });
});

describe("operation budgets on the step record", () => {
  it("copies what a stage reports against its budgets onto that step's record, and nothing onto the others", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const { log } = logger();
    const calls: string[] = [];
    const used = [{ budget: "phase_a_rows" as const, used: 3, limit: 4_000_000 }];
    const result = await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      stages: okStages(calls, { late_meta: () => Promise.resolve({ ops: used }) }),
      baseline: () => Promise.resolve({}),
    });
    expect(result.steps.find((s) => s.name === "late_meta")?.ops).toEqual(used);
    expect(result.steps.filter((s) => s.ops !== undefined).map((s) => s.name)).toEqual(["late_meta"]);
  });
});

describe("boot helpers", () => {
  it("mints ULIDs that satisfy RunId and sort by time", () => {
    const a = ulid(1_000_000, new Uint8Array(10).fill(1));
    const b = ulid(1_000_001, new Uint8Array(10).fill(1));
    expect(RunId.safeParse(a).success).toBe(true);
    expect(RunId.safeParse(ulid(Date.now())).success).toBe(true);
    expect(a < b).toBe(true);
    expect(a.slice(0, 10)).not.toBe(b.slice(0, 10));
    expect(a.slice(10)).toBe(b.slice(10));
  });

  it("resolves the home region from AWS_REGION and exits 65 without one", () => {
    expect(resolveHomeRegion({ AWS_REGION: "eu-west-1" })).toBe("eu-west-1");
    expect(resolveHomeRegion({ AWS_DEFAULT_REGION: "ap-south-1" })).toBe("ap-south-1");
    expect(() => resolveHomeRegion({})).toThrow(ConfigInvalidError);
    expect(() => resolveHomeRegion({ AWS_REGION: "nowhere" })).toThrow(ConfigInvalidError);
    try {
      resolveHomeRegion({});
    } catch (e) {
      expect((e as ConfigInvalidError).exitCode).toBe(65);
    }
    expect(emptyArtifacts()).toMatchObject({ receipts: [], self_drift: false, baseline: null });
    // posted had one producer, the retired Slack 200; the artifacts carry no such field.
    expect("posted" in emptyArtifacts()).toBe(false);
  });
});

describe("runLifecycle", () => {
  // The learn step stands between late meta and render; the graph step before rules; the investigate step after rules;
  // the cases step before render; the agents step after persist_post.
  it("runs the eighteen steps in order on a healthy estate and exits 0", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    const { log, records } = logger();
    const persist: Stage = (_ctx, a) => {
      calls.push("persist_post");
      a.push_status = 200;
      return Promise.resolve({ note: "posted" });
    };
    const result = await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      stages: okStages(calls, { persist_post: persist }),
      baseline: () => Promise.resolve({ note: "BOOTSTRAP" }),
    });
    expect(result.state).toBe("COMPLETE");
    expect(result.summary.exit_code).toBe(0);
    expect(result.steps.map((s) => s.name)).toEqual([...STEP_NAMES]);
    expect(result.steps.every((s) => s.outcome === "ok")).toBe(true);
    expect(calls).toEqual([
      "selfcheck",
      "collect_aws",
      "collect_k8s",
      // the vulns step.
      "vulns",
      "normalise",
      "diff",
      "graph",
      "rules",
      "investigate",
      "late_meta",
      "learn",
      "cases",
      "render",
      "persist_post",
      // the agents step runs after the post.
      "agents",
    ]);
    expect(RunId.safeParse(result.run_id).success).toBe(true);
    expect(result.artifacts.hub?.account).toBe(HUB);
    expect(result.artifacts.plan?.accounts.map((a) => a.account)).toEqual([HUB]);
    expect(result.artifacts.plan?.home_region).toBe("us-west-2");
    expect(result.summary.coverage).toMatchObject({ accounts: 1, accounts_failed: 0, regions: 17, org_mode: "none" });
    expect(result.steps.find((s) => s.name === "scope")?.note).toBe("BOOTSTRAP");
    expect(result.steps.find((s) => s.name === "exit")?.note).toBe("exit:0");
    const summary = records().find((r) => r.msg === "run.summary");
    expect(summary).toBeDefined();
    expect((summary?.summary as { exit_code: number } | undefined)?.exit_code).toBe(0);
    expect(records().every((r) => !JSON.stringify(r).includes("eyJhbGciOiJSUzI1NiJ9"))).toBe(true);
  });

  // The tick gate (src/run/gate.ts) runs after the credential broker exists and before self-check #1. On "no" the
  // lifecycle returns here: no stage runs, so no ledger record and no state object is written, and the process exits
  // 0. The emptiness is what the dead-man rests on — a skipped tick that wrote a ledger record would hold the
  // heartbeat green while nothing had looked at the estate — and ordering the gate before preflight is what keeps a
  // persistently failing preflight to one failed Job per DUE run rather than one per tick.
  it("runs no step, writes nothing and exits 0 when the tick gate says the run is not due", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    const { log, records } = logger();
    const result = await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      stages: okStages(calls),
      baseline: () => Promise.resolve({}),
      gate: () => Promise.resolve({ run: false, reason: "not_due", sentence: "nothing is due" }),
    });
    expect(calls).toEqual([]);
    expect(result.steps.map((s) => s.name)).toEqual(["boot"]);
    expect(result.state).toBe("COMPLETE");
    expect(result.summary.exit_code).toBe(0);
    expect(result.summary.coverage).toBeNull();
    expect(result.skipped).toEqual({ run: false, reason: "not_due", sentence: "nothing is due" });
    expect(records().some((r) => r.msg === "run.tick.skipped")).toBe(true);
    // The exit step is the run's own ledger-shaped line; a skipped tick does not write one either.
    expect(records().some((r) => r.msg === "run.summary")).toBe(false);
  });

  it("combines stage states by severity and exposes salt, nonces and step context to stages", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    let seen: { nonces: number; salt: number; step: string; hasSignal: boolean } | null = null;
    const stages = okStages(calls, {
      collect_aws: (ctx) => {
        seen = {
          nonces: ctx.run.canary_nonces.length,
          salt: ctx.run.salt.length,
          step: ctx.budget.name,
          hasSignal: ctx.signal instanceof AbortSignal,
        };
        return Promise.resolve({ state: "PARTIAL", note: "Throttled" });
      },
      // A later stage that degrades with a note (the model step, before removed it).
      render: () => Promise.resolve({ state: "DEGRADED", note: "LLM_UNAVAILABLE" }),
      persist_post: () => Promise.resolve({}),
    });
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages,
      baseline: () => Promise.resolve({}),
    });
    expect(result.state).toBe("DEGRADED");
    expect(result.summary.exit_code).toBe(3);
    expect(result.steps.find((s) => s.name === "collect_aws")).toMatchObject({
      state: "PARTIAL",
      note: "Throttled",
      outcome: "ok",
    });
    expect(result.steps.find((s) => s.name === "render")?.state).toBe("DEGRADED");
    expect(seen).toEqual({ nonces: CANARY_NONCES, salt: 32, step: "collect_aws", hasSignal: true });
  });

  it("fails at the first stage that throws, and runs no stage after it", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const first = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: testStages({ selfcheck: () => Promise.reject(new Error("selfcheck threw")) }),
      baseline: () => Promise.resolve({}),
    });
    expect(first.state).toBe("FAILED");
    expect(first.summary.failed_step).toBe("selfcheck");
    expect(first.steps.map((s) => s.name)).toEqual(["boot", "selfcheck", "exit"]);
    expect(first.steps[1]).toMatchObject({ outcome: "failed", error_code: "Error" });
    expect(first.summary.exit_code).toBe(1);

    const calls: string[] = [];
    const boom = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages(calls, { rules: () => Promise.reject(new Error("rule V-004 threw")) }),
      baseline: () => Promise.resolve({}),
    });
    expect(boom.state).toBe("FAILED");
    expect(boom.summary.failed_step).toBe("rules");
    expect(calls).toEqual(["selfcheck", "collect_aws", "collect_k8s", "vulns", "normalise", "diff", "graph"]);
    expect(boom.steps.find((s) => s.name === "rules")?.error_code).toBe("Error");
  });

  // The subject changed: 70 waits on no post. A FAILED_POST run stays 1; a run that ends carrying drift exits
  // 70 though nothing was delivered.
  it("turns a failed post into FAILED_POST and SELF_DRIFT into exit 70 whatever was delivered", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const drift: Stage = (_ctx, a) => {
      a.self_drift = true;
      return Promise.resolve({ note: "SELF_DRIFT" });
    };
    const unposted = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], { selfcheck: drift, persist_post: () => Promise.reject(new Error("sink unreachable")) }),
      baseline: () => Promise.resolve({}),
    });
    expect(unposted.state).toBe("FAILED_POST");
    expect(unposted.summary.exit_code).toBe(1);
    expect("self_drift_posted" in unposted.summary).toBe(false);

    const posted = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], {
        selfcheck: drift,
        persist_post: () => Promise.resolve({}),
      }),
      baseline: () => Promise.resolve({}),
    });
    expect(posted.state).toBe("COMPLETE");
    expect(posted.summary.exit_code).toBe(70);
    expect(posted.summary.self_drift).toBe(true);
  });

  it("marks a denied spoke PARTIAL at scope and keeps going", async () => {
    sts
      .on(AssumeRoleCommand)
      .rejects(Object.assign(new Error("AccessDenied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } }));
    const paths = estate(
      `${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "${HUB}"\n  - id: "210987654321"\n`,
    );
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages(calls),
      baseline: () => Promise.resolve({}),
    });
    expect(result.state).toBe("PARTIAL");
    expect(result.summary.exit_code).toBe(2);
    expect(result.summary.coverage?.accounts_failed).toBe(1);
    // dataservices joined the regional set; so did elb, apigateway and accessanalyzer.
    expect(result.summary.coverage?.receipts.failed).toBe(28);
    expect(calls).toHaveLength(15);
  });

  it("applies the on_breach table when a stage overruns: partial keeps going, fail stops", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    const hang: Stage = () => new Promise<never>(() => undefined);
    const partial = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages(calls, { collect_aws: hang }),
      baseline: () => Promise.resolve({}),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(15 * 60 * 1000 + 1000);
    const r = await partial;
    expect(r.state).toBe("PARTIAL");
    expect(r.steps.find((s) => s.name === "collect_aws")).toMatchObject({
      outcome: "breached",
      error_code: "DeadlineExceeded",
      state: "PARTIAL",
    });
    expect(calls).toEqual([
      "selfcheck",
      "collect_k8s",
      // the vulns step.
      "vulns",
      "normalise",
      "diff",
      "graph",
      "rules",
      "investigate",
      "late_meta",
      "learn",
      "cases",
      "render",
      "persist_post",
      // the agents step runs after the post.
      "agents",
    ]);

    const recordFailure = vi.fn(() => Promise.resolve());
    const stopped = runLifecycle({
      config,
      gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "due", recordFailure }),
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([]),
      baseline: hang,
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(STEP_WALL_MS.scope + 1000);
    const s = await stopped;
    expect(s.state).toBe("FAILED");
    expect(s.summary.failed_step).toBe("scope");
    expect(s.steps.map((st) => st.name)).toEqual(["boot", "selfcheck", "scope", "exit"]);
    expect(recordFailure).toHaveBeenCalledWith(expect.objectContaining({ step: "scope", reason: "time_limit" }));
  });

  it("records a terminal timeout even when the step returns within its grace period", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const recordFailure = vi.fn(() => Promise.resolve());
    const stopped = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "due", recordFailure }),
      stages: okStages([]),
      baseline: () => new Promise((resolve) => setTimeout(() => resolve({}), STEP_WALL_MS.scope + 500)),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(STEP_WALL_MS.scope + 1000);
    const result = await stopped;
    expect(result.summary).toMatchObject({ state: "FAILED", failed_step: "scope" });
    expect(result.steps.map((step) => step.name)).toEqual(["boot", "selfcheck", "scope", "exit"]);
    expect(recordFailure).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ step: "scope", reason: "time_limit" }),
    );
  });

  it("names every step that overran a DEGRADED wall on the artifacts: BREACHED when it never returned, OVERRAN when it returned in the grace; a PARTIAL wall the stage never returned from is BREACHED too", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    // normalise (15 s wall) hands back its value inside the grace; diff (5 s wall) never returns.
    const late: Stage = () => new Promise((resolve) => setTimeout(() => resolve({}), 15_500));
    const hang: Stage = () => new Promise<never>(() => undefined);
    const run = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages(calls, { normalise: late, diff: hang }),
      baseline: () => Promise.resolve({}),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(60_000);
    const r = await run;
    expect(r.state).toBe("DEGRADED");
    expect(r.steps.find((s) => s.name === "normalise")).toMatchObject({ outcome: "breached", state: "DEGRADED" });
    expect(r.steps.find((s) => s.name === "diff")).toMatchObject({
      outcome: "breached",
      error_code: "DeadlineExceeded",
    });
    // The runner's own causes, by step, in the order they happened: what the render step unions into degraded_by.
    // normalise handed back a whole output past its wall; diff never did.
    expect(r.artifacts.degraded_by).toEqual(["STEP_NORMALISE_OVERRAN", "STEP_DIFF_BREACHED"]);
    expect(calls).toEqual([
      "selfcheck",
      "collect_aws",
      "collect_k8s",
      "vulns",
      "graph",
      "rules",
      "investigate",
      "late_meta",
      "learn",
      "cases",
      "render",
      "persist_post",
      // the agents step runs after the post.
      "agents",
    ]);
    // A PARTIAL wall the stage never returned from is a note too: the collect stage writes COLLECT_PARTIAL only
    // when it returns, and the PARTIAL alone does not survive a later DEGRADED.
    const partial = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], { collect_k8s: hang }),
      baseline: () => Promise.resolve({}),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(60_000);
    const p = await partial;
    expect(p.state).toBe("PARTIAL");
    expect(p.artifacts.degraded_by).toEqual(["STEP_COLLECT_K8S_BREACHED"]);
  });

  // The rules stage never reads its abort signal: a return past its wall is all its rules evaluated, so the run keeps
  // its state with a note. A stage the run stopped waiting for still degrades the run.
  it("notes a rules step that returned past its wall and keeps the run's state; a rules step the run stopped degrades it", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const wall = STEP_WALL_MS.rules;
    const late: Stage = () => new Promise((resolve) => setTimeout(() => resolve({}), wall + 500));
    const hang: Stage = () => new Promise<never>(() => undefined);
    const run = (rules: Stage) =>
      runLifecycle({
        config,
        log: createObsLogger({ level: "silent" }),
        env: ENV,
        paths,
        stages: okStages([], { rules }),
        baseline: () => Promise.resolve({}),
        graceMs: 1000,
      });
    const overran = run(late);
    await vi.advanceTimersByTimeAsync(60_000);
    const o = await overran;
    expect(o.state).toBe("COMPLETE");
    expect(o.steps.find((s) => s.name === "rules")).toMatchObject({ outcome: "breached", state: "COMPLETE" });
    expect(o.steps.find((s) => s.name === "rules")?.error_code).toBeUndefined();
    expect(o.artifacts.degraded_by).toEqual(["STEP_RULES_OVERRAN"]);
    const stopped = run(hang);
    await vi.advanceTimersByTimeAsync(60_000);
    const c = await stopped;
    expect(c.state).toBe("DEGRADED");
    expect(c.steps.find((s) => s.name === "rules")).toMatchObject({
      outcome: "breached",
      error_code: "DeadlineExceeded",
      state: "DEGRADED",
    });
    expect(c.artifacts.degraded_by).toEqual(["STEP_RULES_BREACHED"]);
  });

  it("a collect wall breach outlives a later model degrade, and the runner adds no note of its own to a collect stage's grace return", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const hang: Stage = () => new Promise<never>(() => undefined);
    const outOfCredits: Stage = () => Promise.resolve({ state: "DEGRADED", note: "LLM_KEY_EXHAUSTED" });
    // An out-of-credits day with a collect cell stalled at the full scan's 15-minute wall: the state is DEGRADED
    // (worst of PARTIAL and DEGRADED), so only the note can tell the digest a planned read was abandoned.
    const breached = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], { collect_aws: hang, late_meta: outOfCredits }),
      baseline: () => Promise.resolve({}),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(18 * 60_000);
    const b = await breached;
    expect(b.state).toBe("DEGRADED");
    expect(b.steps.find((s) => s.name === "collect_aws")).toMatchObject({
      outcome: "breached",
      state: "PARTIAL",
      error_code: "DeadlineExceeded",
    });
    expect(b.steps.find((s) => s.name === "late_meta")).toMatchObject({ note: "LLM_KEY_EXHAUSTED", state: "DEGRADED" });
    expect(b.artifacts.degraded_by).toEqual(["STEP_COLLECT_AWS_BREACHED"]);
    // The same wall, but the stage hands back inside the grace what the real collect stage hands back once its signal
    // fired: PARTIAL with COLLECT_PARTIAL, the cells it abandoned counted (collect.breach.test). Which word the wall
    // gets — BREACHED for those cells, OVERRAN only with every cell receipted — is that stage's own note in the
    // composition; the runner writes nothing on this branch, so it can never call the output whole over the stage's
    // evidence. The state effect is unchanged.
    const late: Stage = () =>
      new Promise((resolve) =>
        setTimeout(() => resolve({ state: "PARTIAL", note: "COLLECT_PARTIAL" }), FULL_SCAN_COLLECT_WALL_MS + 500),
      );
    const overran = runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], { collect_aws: late }),
      baseline: () => Promise.resolve({}),
      graceMs: 1000,
    });
    await vi.advanceTimersByTimeAsync(18 * 60_000);
    const o = await overran;
    expect(o.state).toBe("PARTIAL");
    expect(o.steps.find((s) => s.name === "collect_aws")).toMatchObject({
      outcome: "breached",
      state: "PARTIAL",
      note: "COLLECT_PARTIAL",
    });
    expect(o.artifacts.degraded_by).toEqual([]);
  });

  it("runs the collection stage for an enrolled cluster from ECS", async () => {
    const arn = `arn:aws:eks:us-west-2:${HUB}:cluster/selected`;
    const paths = estate(`${SINGLE_ACCOUNT}kubernetes:\n  enabled: false\n  remote_eks_arns: ["${arn}"]\n`);
    eks.on(ListClustersCommand).resolves({ clusters: ["selected"] });
    const calls: string[] = [];
    const run = await runLifecycle({
      config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
      log: createObsLogger({ level: "silent" }),
      env: { ...ENV, WARDEN_RUNTIME: "ecs" },
      paths,
      stages: okStages(calls),
      baseline: idleBaseline,
    });
    expect(run.artifacts.plan?.cells.some((cell) => cell.remote_eks_arn === arn)).toBe(true);
    expect(calls).toContain("collect_k8s");
  });

  it("skips AWS collection on a satellite and kubernetes when disabled, and requires a home region", async () => {
    const satellite = estate(
      `${MINIMAL_CONFIG_YAML}instance_id: sat-1\naws:\n  enabled: false\norg:\n  mode: none\naccounts:\n  - id: "${HUB}"\n`,
      "wardensec",
    );
    const config = loadConfig({ paths: satellite, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    const r = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths: satellite,
      stages: okStages(calls),
      baseline: () => Promise.resolve({}),
    });
    expect(r.steps.find((s) => s.name === "collect_aws")).toMatchObject({ outcome: "skipped", note: "AwsDisabled" });
    expect(calls).not.toContain("collect_aws");
    expect(r.artifacts.plan?.cells.every((c) => c.collector === "k8s")).toBe(true);

    const noK8s = estate(`${SINGLE_ACCOUNT}kubernetes:\n  enabled: false\n`);
    const cfg = loadConfig({ paths: noK8s, env: {}, needs: NEEDS_RUN });
    const k = await runLifecycle({
      config: cfg,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths: noK8s,
      stages: okStages([]),
      baseline: () => Promise.resolve({}),
    });
    expect(k.steps.find((s) => s.name === "collect_k8s")).toMatchObject({
      outcome: "skipped",
      note: "KubernetesDisabled",
    });

    await expect(
      runLifecycle({
        config: cfg,
        log: createObsLogger({ level: "silent" }),
        env: {},
        paths: noK8s,
        stages: testStages(),
        baseline: idleBaseline,
      }),
    ).rejects.toBeInstanceOf(ConfigInvalidError);
  });

  it("propagates boot-class errors from the hub (exit 64/65) instead of recording a FAILED step", async () => {
    sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN.replace("arn:aws:", "arn:aws-cn:") });
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const e = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([]),
      baseline: () => Promise.resolve({}),
    }).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ConfigInvalidError);
    expect((e as ConfigInvalidError).code).toBe("PARTITION_UNSUPPORTED");
  });

  it("runCommand needs a loaded configuration and returns a run outcome", async () => {
    await expect(
      runCommand({ command: { name: "run" }, log: createObsLogger({ level: "silent" }) }),
    ).rejects.toBeInstanceOf(UsageError);
  });
});

describe("runLifecycle: degraded model and render steps", () => {
  // The model step this test's first half was about is gone (it had stopped grading the run). What stays is the
  // other half: a projector refusal anywhere else is a defect, and FAILED.
  it("fails the run on a projector refusal at collection", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const failed = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([], { collect_aws: () => Promise.reject(new ProjectionRejected("SCHEMA", "x")) }),
      baseline: () => Promise.resolve({}),
    });
    expect(failed.state).toBe("FAILED");
  });
});

// The lifecycle hands the gate fold's signed watch scope to planning. Deleting that hand-off must fail
// here: an account the signed scope leaves out is a SKIPPED(ByPolicy) receipt and is never assumed into.
describe("the gate's signed watch scope reaches planning", () => {
  it("skips an account the signed scope.accounts excepts, with no AssumeRole into it", async () => {
    const SPOKE = "210987654321";
    sts.on(AssumeRoleCommand).resolves({
      Credentials: {
        AccessKeyId: "ASIAEXAMPLE000000000",
        SecretAccessKey: "secret",
        SessionToken: "token",
        Expiration: new Date(Date.now() + 3_600_000),
      },
    });
    const paths = estate(`${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "${HUB}"\n  - id: "${SPOKE}"\n`);
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const policy = {
      ...config.policy,
      scope: { ...config.policy.scope, accounts: { mode: "except", accounts: [SPOKE] } },
    } as typeof config.policy;
    const calls: string[] = [];
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages(calls),
      baseline: () => Promise.resolve({}),
      gate: () => Promise.resolve({ run: true, trigger: "scheduled", sentence: "due", policy }),
    });
    const receipts = result.artifacts.plan?.receipts ?? [];
    const spoke = receipts.filter((r) => r.account === SPOKE);
    expect(spoke.length).toBeGreaterThan(0);
    expect(spoke.every((r) => r.status === "SKIPPED" && r.reason === "ByPolicy")).toBe(true);
    const assumed = sts.commandCalls(AssumeRoleCommand).map((c) => String(c.args[0].input.RoleArn));
    expect(assumed.filter((arn) => arn.includes(SPOKE))).toEqual([]);
    // Without the signed scope, the same estate assumes into the spoke.
    sts.resetHistory();
    await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      stages: okStages([]),
      baseline: () => Promise.resolve({}),
    });
    expect(sts.commandCalls(AssumeRoleCommand).some((c) => String(c.args[0].input.RoleArn).includes(SPOKE))).toBe(true);
  });

  // the gate fold's signed budget.region_concurrency retunes the run's limits before planning, and planning resolves
  // that many accounts' regions side by side (the release default is four).
  it("plans with the signed region_concurrency of the gate's fold", async () => {
    const spokes = ["210987654321", "210987654322", "234567890123"];
    sts.on(AssumeRoleCommand).resolves({
      Credentials: {
        AccessKeyId: "ASIAEXAMPLE000000000",
        SecretAccessKey: "secret",
        SessionToken: "token",
        Expiration: new Date(Date.now() + 3_600_000),
      },
    });
    let inflight = 0;
    let most = 0;
    account.on(ListRegionsCommand).callsFake(async () => {
      inflight += 1;
      most = Math.max(most, inflight);
      await new Promise((r) => setTimeout(r, 20));
      inflight -= 1;
      return {
        Regions: STATIC_REGIONS.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })),
      };
    });
    const ids = [HUB, ...spokes].map((id) => `  - id: "${id}"\n`).join("");
    const paths = estate(`${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n${ids}`);
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const run = (policy?: typeof config.policy) =>
      runLifecycle({
        config,
        log: createObsLogger({ level: "silent" }),
        env: ENV,
        paths,
        stages: okStages([]),
        baseline: () => Promise.resolve({}),
        gate: () =>
          Promise.resolve({
            run: true,
            trigger: "scheduled",
            sentence: "due",
            ...(policy === undefined ? {} : { policy }),
          }),
      });
    await run({ ...config.policy, budget: { ...config.policy.budget, region_concurrency: 1 } });
    expect(most).toBe(1);
    most = 0;
    await run();
    expect(most).toBeGreaterThan(1);
  });
});

// the cadence's tick does its work, and the cadence keeps its state and its signals.
describe("warden run: the tick's work and the cadence's state", () => {
  const T0 = Date.parse("2026-10-20T10:00:00Z");
  const main = { config: { scan: { profile: "full" }, aws: { enabled: true } } };
  const ranResult = (): RunResult =>
    ({
      run_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
      state: "COMPLETE",
      summary: {},
      artifacts: { self_drift: false, posted: true },
      steps: [],
    }) as unknown as RunResult;
  const worked = (outcome: TickWorkResult["outcome"]): TickWorkResult => ({
    outcome,
    reasons: outcome === "ok" ? [] : ["lane_incomplete"],
    lane: { objects: 2, events: 5, complete: outcome === "ok", status: "OK" },
    refresh: null,
    records: null,
    rules: null,
    receipt: null,
    signals: [],
  });

  async function drive(
    deps: Parameters<typeof makeRunCommand>[0],
    over: { aws?: boolean } = {},
  ): Promise<{ lines: Record<string, unknown>[]; sweeps: RunOptions[] }> {
    const clock = new VirtualClock(T0);
    const sweeps: RunOptions[] = [];
    const l = logger();
    const command = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      lifecycle: (o) => {
        sweeps.push(o);
        return Promise.resolve(ranResult());
      },
      ...deps,
    });
    await clock.drive(
      command({
        command: { name: "run" },
        config: (over.aws === false ? { config: { scan: { profile: "full" } } } : main) as never,
        log: l.log,
        env: {},
      }),
    );
    return { lines: l.records(), sweeps };
  }

  it("settles the tick's outstanding snapshot write before the command returns", async () => {
    const store = new StateStore({ s3: fakeBucket().client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    let saved = false;
    vi.spyOn(store, "putBytesOnce").mockImplementation(async () => {
      for (let i = 0; i < 4; i++) await new Promise<void>((resolve) => setImmediate(resolve));
      saved = true;
      return "written";
    });
    await drive({
      cadenceStore: null,
      tick: () => {
        optionalWrite(
          () => Promise.resolve("saved"),
          () => store.putBytesOnce("snapshot", Buffer.from("{}"), "application/json"),
        );
        return Promise.resolve(worked("ok"));
      },
    });
    expect(saved).toBe(true);
  });

  it("answers the tick with the outcome its work reached and logs what it read, as closed counts", async () => {
    const calls: TickCall[] = [];
    const { lines } = await drive({
      cadenceStore: null,
      tick: (c) => {
        calls.push(c);
        return Promise.resolve(worked("ok"));
      },
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.mark).toBe(T0);
    const tick = lines.find((l) => l.msg === "cadence.tick");
    expect(tick).toMatchObject({ outcome: "ok", lane_objects: 2, lane_events: 5, lane_complete: true });
  });

  it("a tick whose work read less than it was asked answers partial, and one that threw answers failed", async () => {
    const partial = await drive({ cadenceStore: null, tick: () => Promise.resolve(worked("partial")) });
    const logged = (lines: Record<string, unknown>[]) => lines.find((l) => l.msg === "cadence.tick");
    expect(logged(partial.lines)).toMatchObject({ outcome: "partial", reasons: ["lane_incomplete"] });
    const failed = await drive({ cadenceStore: null, tick: () => Promise.reject(new Error("x")) });
    expect(logged(failed.lines)).toMatchObject({ outcome: "failed" });
  });

  it("a tick that threw is a warning with its closed error, and one that worked stays info", async () => {
    const logged = (lines: Record<string, unknown>[]) => lines.find((l) => l.msg === "cadence.tick");
    const denied = Object.assign(new Error("arn:aws:s3:::acme-bucket token=hunter2"), {
      name: "AccessDenied",
      $fault: "client",
      $metadata: { httpStatusCode: 403 },
    });
    const failed = await drive({ cadenceStore: null, tick: () => Promise.reject(denied) });
    expect(logged(failed.lines)).toMatchObject({
      level: "warn",
      outcome: "failed",
      error: { name: "AccessDenied", http_status: 403 },
    });
    expect(JSON.stringify(failed.lines)).not.toMatch(/acme|arn:|hunter2/);
    const ok = await drive({ cadenceStore: null, tick: () => Promise.resolve(worked("ok")) });
    expect(logged(ok.lines)).toMatchObject({ level: "info" });
    expect(logged(ok.lines)).not.toHaveProperty("error");
  });

  it("an install that does not watch AWS owes the tick nothing", async () => {
    const { lines } = await drive({ cadenceStore: null }, { aws: false });
    const tick = lines.find((l) => l.msg === "cadence.tick");
    expect(tick).toMatchObject({ outcome: "ok" });
  });

  it("persists the last answered mark, so the next pod can tell a mark nobody ticked", async () => {
    const store = memoryCadenceStore(null);
    await drive({ cadenceStore: store, tick: () => Promise.resolve(worked("ok")) });
    expect(store.current()).toMatchObject({ v: 1, last_tick_mark: T0, overrun_streak: 0 });
  });

  it("hands the sweep what the ticks found about the lane, to file with its own self signals", async () => {
    const stalled = {
      code: "LANE_STALLED" as const,
      account: "123456789012" as never,
      region: "eu-west-1" as never,
      subject: "queue_backlog" as never,
    };
    const { sweeps, lines } = await drive({
      cadenceStore: null,
      tick: () => Promise.resolve({ ...worked("ok"), signals: [stalled] }),
    });
    expect(sweeps[0]?.tick_signals).toEqual([stalled]);
    expect(lines.find((l) => l.msg === "cadence.tick")).toMatchObject({ signals: 1 });
  });

  it("hands the sweep the signals the cadence raised before it began, and the overrun the last sweep left", async () => {
    const store = memoryCadenceStore({
      v: 1,
      last_tick_mark: T0 - 3 * TICK_PERIOD_MS,
      overrun_streak: 2,
      overrun_s: 90,
    });
    const { sweeps } = await drive({ cadenceStore: store, tick: () => Promise.resolve(worked("ok")) });
    expect(sweeps).toHaveLength(1);
    const codes = (sweeps[0]?.cadence_signals ?? []).map((s) => [
      s.code,
      s.code === "TICK_SKIPPED" ? s.reason : s.streak,
    ]);
    expect(codes).toEqual([
      ["TICK_SKIPPED", "no_tick"],
      ["TICK_SKIPPED", "no_tick"],
      ["SWEEP_OVERRUN", 2],
    ]);
  });
});

// The deployment supplies no fixture targets. Only the cases step plans with the run's checked exact targets.
describe("the deployed run's exact targets", () => {
  it("reads exact targets for code-built plans and keeps planning outside the agents step", () => {
    expect(Object.keys(deployedStageSeams())).not.toContain("caseTargets");
    const cases = readFileSync(new URL("./steps/cases.ts", import.meta.url), "utf8");
    expect(cases).toContain("(deps.caseTargets ?? runCaseTargets)(ctx, a)");
    const agents = readFileSync(new URL("./steps/agents.ts", import.meta.url), "utf8");
    expect(agents).not.toContain("runCaseTargets");
    expect(agents).not.toContain("writeCasePlans");
  });
});

describe("runLifecycle: shutdown cancellation", () => {
  it("propagates termination from makeRunCommand to the active stage, halts later steps and items, and restores listeners", async () => {
    const beforeTerm = [...process.listeners("SIGTERM")];
    const beforeInt = [...process.listeners("SIGINT")];
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const calls: string[] = [];
    let stageObservedAbort = false;
    let logLoads = 0;

    const stages = okStages(calls, {
      collect_aws: async (ctx) => {
        calls.push("collect_aws");
        expect(ctx.signal.aborted).toBe(false);
        const added = process.listeners("SIGTERM").filter((fn) => !beforeTerm.includes(fn));
        expect(added).toHaveLength(1);
        const aborted = new Promise<void>((resolve) => {
          ctx.signal.addEventListener(
            "abort",
            () => {
              stageObservedAbort = true;
              resolve();
            },
            { once: true },
          );
        });
        (added[0] as () => void)();
        await aborted;
        return { state: "PARTIAL", note: "COLLECT_PARTIAL" };
      },
    });

    const command = makeRunCommand({
      tick: () =>
        Promise.resolve({
          outcome: "ok",
          reasons: [],
          lane: null,
          refresh: null,
          records: null,
          rules: null,
          receipt: null,
          signals: [],
        }),
      cadenceStore: null,
      stages: () => ({ stages, baseline: idleBaseline, env: ENV, paths, awsTime: null }),
      loadLog: () => {
        logLoads += 1;
        return config;
      },
    });

    const outcome = await command({
      command: { name: "run" },
      config,
      log: createObsLogger({ level: "silent" }),
      env: { ...ENV, WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/etc/wardensec-log/config.yaml" },
      paths,
    });

    expect(stageObservedAbort).toBe(true);
    expect(calls).toEqual(["selfcheck", "collect_aws"]);
    expect(logLoads).toBe(0);
    expect(outcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
    expect(process.listenerCount("SIGTERM")).toBe(beforeTerm.length);
    expect(process.listenerCount("SIGINT")).toBe(beforeInt.length);
  });

  it("disposes active stage timers synchronously when hardStop cuts off a stalled commit settlement", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    try {
      const paths = estate();
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const ctl = new AbortController();
      const stages = okStages([], {
        persist_post: async (_ctx, a) => {
          a.committing = true;
          a.commitSettled = new Promise<void>(() => undefined);
          ctl.abort(new Error("SIGTERM"));
          return await new Promise<never>(() => undefined);
        },
      });

      const command = makeRunCommand({
        signal: ctl.signal,
        shutdownGraceMs: 20_000,
        cadenceStore: null,
        tick: () =>
          Promise.resolve({
            outcome: "ok",
            reasons: [],
            lane: null,
            refresh: null,
            records: null,
            rules: null,
            receipt: null,
            signals: [],
          }),
        stages: () => ({ stages, baseline: idleBaseline, env: ENV, paths, awsTime: null, graceMs: 5_000 }),
      });

      const pending = command({
        command: { name: "run" },
        config,
        log: createObsLogger({ level: "silent" }),
        env: { ...ENV, WARDEN_LOG_SUSPENDED: "true" },
        paths,
      });

      await vi.advanceTimersByTimeAsync(20_000);
      const outcome = await pending;
      expect(outcome).toEqual({ kind: "run", outcome: { state: "FAILED", self_drift: false } });
      // The 68 s persist_post Deadline timer must already be disposed when the command returns.
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ["ends", 12_000, 0],
    ["never ends", 20_000, 1],
  ])("on ECS waits for a stage that outlives its grace after the commit, which %s", async (how, took, calls) => {
    vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) });
    try {
      const paths = estate();
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const ctl = new AbortController();
      const undrained = vi.fn();
      const stages = okStages([], {
        persist_post: async (_ctx, a) => {
          a.committed = true;
          a.committed_state = "COMPLETE";
          ctl.abort(new Error("SIGTERM"));
          await new Promise<void>((resolve) => {
            if (how === "ends") setTimeout(resolve, 12_000);
          });
          return {};
        },
      });
      const command = makeRunCommand({
        signal: ctl.signal,
        shutdownGraceMs: 20_000,
        cadenceStore: null,
        tick: () => Promise.reject(new Error("no tick")),
        stages: () => ({ stages, baseline: idleBaseline, env: ENV, paths, awsTime: null, graceMs: 5_000 }),
      });
      let ended = false;
      const pending = command({
        command: { name: "run" },
        config,
        log: createObsLogger({ level: "silent" }),
        env: { ...ENV, WARDEN_LOG_SUSPENDED: "true" },
        paths,
        undrained,
      }).finally(() => {
        ended = true;
      });
      await vi.advanceTimersByTimeAsync(took - 1);
      expect(ended).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await pending;
      expect(undrained).toHaveBeenCalledTimes(calls);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([true, false])(
    "settles the sidecar outcome before client shutdown (payload succeeds=%s)",
    async (success) => {
      const paths = estate();
      const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      const store = new StateStore({ s3: fakeBucket().client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      const order: string[] = [];
      vi.spyOn(store, "putBytesOnce").mockImplementation(async (key) => {
        await new Promise<void>((resolve) => setTimeout(resolve, 10));
        order.push(key);
        if (!success && key === "payload") throw new Error("write failed");
        return "written";
      });
      const destroy = vi.spyOn(ClientFactory.prototype, "destroy").mockImplementation(() => {
        order.push("destroy");
      });
      try {
        const stages = okStages([], {
          agents: () => {
            optionalWrite(
              async () => {
                await store.putBytesOnce("payload", Buffer.from("[]"), "application/json");
                return "saved";
              },
              (outcome) => store.putBytesOnce(outcome.state, Buffer.from("{}"), "application/json"),
            );
            return Promise.resolve({});
          },
        });
        const result = await runLifecycle({
          config,
          log: silentLog,
          env: ENV,
          paths,
          stages,
          baseline: idleBaseline,
          awsTime: null,
        });
        expect(result.state).toBe("COMPLETE");
        expect(order).toEqual(["payload", success ? "saved" : "failed", "destroy"]);
      } finally {
        destroy.mockRestore();
      }
    },
  );

  it("isolates concurrent runs and stops draining a stuck sweep at the hard deadline", async () => {
    const store = new StateStore({ s3: fakeBucket().client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    let release!: () => void;
    vi.spyOn(store, "putBytesConditional").mockImplementation(
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    const writes = new OptionalWrites();
    const stop = new AbortController();
    const work = writes.run(() =>
      optionalWrite(
        async () => {
          await store.putBlastSweep({ v: 1, last_sweep_at: null, entries: [] }, null);
          return "saved";
        },
        () => undefined,
      ),
    );
    let done = false;
    const closing = writes.drain(stop.signal).then(() => {
      done = true;
    });
    await new OptionalWrites().drain();
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(done).toBe(false);
    stop.abort();
    await closing;
    expect(done).toBe(true);
    release();
    await work;
  });

  it("bounds all optional writes together even when a payload has a later deadline", async () => {
    vi.useFakeTimers();
    try {
      const writes = new OptionalWrites();
      let release!: (value: string) => void;
      const payload = new Promise<string>((resolve) => {
        release = resolve;
      });
      const work = writes.run(() =>
        optionalWrite(
          () => payload,
          () => undefined,
          performance.now() + 10 * DETAIL_DEADLINE_MS,
        ),
      );
      let done = false;
      const closing = writes.drain().then(() => {
        done = true;
      });
      await vi.advanceTimersByTimeAsync(2 * DETAIL_DEADLINE_MS - 1);
      expect(done).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await closing;
      expect(done).toBe(true);
      release("saved");
      await work;
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("awaits artifacts.deliveryRecorded before destroying owned clients on both success and fatal error", async () => {
    const paths = estate();
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });

    const runCase = async (throwInAgents: boolean): Promise<string[]> => {
      const order: string[] = [];
      const destroySpy = vi.spyOn(ClientFactory.prototype, "destroy").mockImplementation(() => {
        order.push("clients.destroy");
      });
      try {
        const stages = okStages([], {
          persist_post: (_ctx, a) => {
            a.deliveryRecorded = new Promise<void>((resolve) => {
              setTimeout(() => {
                order.push("deliveryRecorded");
                resolve();
              }, 20);
            });
            return Promise.resolve({});
          },
          agents: () => {
            if (throwInAgents) {
              return Promise.reject(
                new ConfigInvalidError("CONFIG_INVALID", "agents", [{ path: "agents", message: "fatal" }]),
              );
            }
            return Promise.resolve({});
          },
        });
        const runPromise = runLifecycle({
          config,
          log: createObsLogger({ level: "silent" }),
          env: ENV,
          paths,
          stages,
          baseline: idleBaseline,
          awsTime: null,
        });
        if (throwInAgents) await expect(runPromise).rejects.toThrow(ConfigInvalidError);
        else expect((await runPromise).state).toBe("COMPLETE");
        return order;
      } finally {
        destroySpy.mockRestore();
      }
    };

    expect(await runCase(false)).toEqual(["deliveryRecorded", "clients.destroy"]);
    expect(await runCase(true)).toEqual(["deliveryRecorded", "clients.destroy"]);
  });
});
