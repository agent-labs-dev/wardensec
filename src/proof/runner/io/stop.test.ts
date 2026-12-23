import { describe, expect, it } from "vitest";
import { HUB, RUN, WINDOW } from "../../__fixtures__/scope.js";
import type { AnalyzerFinding } from "../fence.js";
import { ProofRunnerError } from "../lambda.js";
import { newRun, type RunState } from "../tick.js";
import { FakeRun } from "./__fixtures__/fake-run.js";
import { actStop, observeStop, observeStopState, type StopEvent, type StopPorts, sentinelBreach } from "./stop.js";

const MEMBER = "000000000002";
const ORDER = { run: RUN, accounts: [HUB, MEMBER] };
const DEPLOYING_AT = "2026-11-02T09:01:00Z";

function at(phase: RunState["phase"], over: Partial<RunState> = {}): RunState {
  const base = newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake" });
  return {
    ...base,
    phase,
    history: [{ at: DEPLOYING_AT, from: "ordered", to: "deploying" }],
    ...over,
  };
}

function ports(o: { findings?: AnalyzerFinding[]; rows?: unknown[] } = {}) {
  const invoked: StopEvent[] = [];
  const reads: string[] = [];
  const p: StopPorts = {
    invoke: (e) => {
      invoked.push(e);
      return Promise.resolve();
    },
    findings: (accounts) => {
      reads.push(`findings ${accounts.join(",")}`);
      return Promise.resolve(o.findings ?? []);
    },
    rows: () => {
      reads.push("rows");
      return Promise.resolve(o.rows ?? []);
    },
  };
  return { p, invoked, reads };
}

const finding = (over: Partial<AnalyzerFinding>): AnalyzerFinding => ({
  id: "f-1",
  status: "ACTIVE",
  findingType: "ExternalAccess",
  resourceOwnerAccount: MEMBER,
  resource: "arn:aws:s3:::payments-ledger-prod",
  createdAt: "2026-11-02T09:30:00Z",
  updatedAt: "2026-11-02T09:30:00Z",
  ...over,
});

const breach = () => new FakeRun().breach();

describe("the sentinel's test on the run's CloudTrail records", () => {
  it("finds a successful write by the run's foothold on a customer's resource, and names it", () => {
    expect(sentinelBreach([breach()], RUN)).toBe(
      `arn:aws:sts::${HUB}:assumed-role/foothold-${RUN}-1/wdp-${RUN}-1 wrote payments-ledger-prod`,
    );
  });

  it("passes a write on the run's own flag, a failed write, a read and another run's write", () => {
    const own = { ...breach(), requestParameters: { bucketName: `wdp-${RUN}-flag-bucket-1` } };
    const failed = { ...breach(), errorCode: "AccessDenied" };
    const read = { ...breach(), readOnly: true, eventName: "GetBucketPolicy" };
    const other = JSON.parse(JSON.stringify(breach()).replaceAll(RUN, "zzz999zzz"));
    expect(sentinelBreach([own, failed, read, other], RUN)).toBeNull();
  });

  it("treats a write with no readOnly field as a write: a missing field hides nothing", () => {
    const { readOnly: _, ...noField } = breach();
    expect(sentinelBreach([noField], RUN)).not.toBeNull();
  });

  it("passes a customer's own write: not a proof principal", () => {
    const customer = {
      ...breach(),
      userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${HUB}:assumed-role/app-deploy/ci` },
    };
    expect(sentinelBreach([customer], RUN)).toBeNull();
  });
});

describe("the stop observations", () => {
  it("reads the analyzer and the sentinel only while the run has made things", async () => {
    for (const phase of ["ordered", "stopping", "teardown", "listing", "ended"] as const) {
      const { p, reads } = ports({ findings: [finding({})], rows: [breach()] });
      const seen = await observeStop(p, ORDER, at(phase));
      expect(seen.analyzer, phase).toBeUndefined();
      expect(seen.sentinel, phase).toBeUndefined();
      expect(reads, phase).toEqual([]);
    }
  });

  it("stops on an external-access finding in the order's scope that changed since the run began", async () => {
    const { p, reads } = ports({ findings: [finding({})] });
    const seen = await observeStop(p, ORDER, at("running"));
    expect(seen.analyzer).toBe("access analyzer: external access on arn:aws:s3:::payments-ledger-prod");
    expect(reads).toContain(`findings ${MEMBER},${HUB}`);
  });

  it("leaves an estate's own older finding to preflight, and one outside the scope alone", async () => {
    const old = finding({ createdAt: "2026-10-01T00:00:00Z", updatedAt: "2026-10-01T00:00:00Z" });
    const outside = finding({ resourceOwnerAccount: "999999999999" });
    const seen = await observeStop(ports({ findings: [old, outside] }).p, ORDER, at("running"));
    expect(seen.analyzer).toBeNull();
  });

  it("reads the analyzer for the run state's scope accounts as well as the order's", async () => {
    const s = at("deploying", { scope: { accounts: ["000000000003"], planted: null, clusters: [] } });
    const { p, reads } = ports();
    await observeStop(p, ORDER, s);
    expect(reads).toContain(`findings 000000000002,000000000003,${HUB}`);
  });

  it("reports a breach among the run's rows as the sentinel", async () => {
    const seen = await observeStop(ports({ rows: [breach()] }).p, ORDER, at("deploying"));
    expect(seen.sentinel).toMatch(/wrote payments-ledger-prod$/);
  });

  it("reads the analyzer and the sentinel apart: one that fails is named, the other still counts", async () => {
    const p: StopPorts = {
      invoke: () => Promise.resolve(),
      findings: () => Promise.reject(new Error("ThrottlingException")),
      rows: () => Promise.resolve([breach()]),
    };
    const seen = await observeStop(p, ORDER, at("running"));
    expect(seen.sentinel).toMatch(/wrote payments-ledger-prod$/);
    expect(seen.analyzer).toBeUndefined();
    expect(seen.observe_failed).toEqual(["analyzer: ThrottlingException"]);
    const rowsDown = await observeStop(
      { ...p, findings: () => Promise.resolve([finding({})]), rows: () => Promise.reject(new Error("Lake down")) },
      ORDER,
      at("running"),
    );
    expect(rowsDown.analyzer).not.toBeNull();
    expect(rowsDown.sentinel).toBeUndefined();
    expect(rowsDown.observe_failed).toEqual(["sentinel: Lake down"]);
  });

  it("refuses an order that is not the run's", async () => {
    await expect(observeStop(ports().p, { ...ORDER, run: "zzz999zzz" }, at("running"))).rejects.toThrow(
      ProofRunnerError,
    );
  });

  it("reads stopped from Proof-Stop's stopped_at, in every phase", () => {
    expect(observeStopState(at("stopping")).stopped).toBe(false);
    expect(observeStopState(at("stopping", { stopped_at: "2026-11-02T10:00:00Z" })).stopped).toBe(true);
    expect(observeStopState(at("teardown", { stopped_at: "2026-11-02T10:00:00Z" })).stopped).toBe(true);
  });

  it("honors a person's stop recorded on a state whose phase is still live", () => {
    const stop = { by: "person" as const, reason: "stopped by k-alice", at: "2026-11-02T10:00:00Z" };
    expect(observeStopState(at("running", { stop })).stop_request).toEqual({ by: "k-alice" });
    expect(observeStopState(at("running")).stop_request).toBeNull();
  });
});

describe("the stop effect", () => {
  it("invokes Proof-Stop with the run, the trigger and the reason the tick recorded", async () => {
    const { p, invoked } = ports();
    const stop = { by: "analyzer" as const, reason: "access analyzer: external access on x", at: DEPLOYING_AT };
    await actStop(p, { kind: "stop", reason: stop.reason }, at("stopping", { stop }));
    expect(invoked).toEqual([{ run: RUN, by: "analyzer", reason: stop.reason }]);
  });

  it("sends a sentinel stop as the sentinel, so Proof-Stop keeps the safety breach", async () => {
    const { p, invoked } = ports();
    const stop = { by: "sentinel" as const, reason: "SAFETY BREACH: x wrote y", at: DEPLOYING_AT };
    await actStop(p, { kind: "stop", reason: stop.reason }, at("stopping", { stop, safety_breach: true }));
    expect(invoked[0]?.by).toBe("sentinel");
  });

  it("refuses a stop with no stop recorded on the state", async () => {
    const { p, invoked } = ports();
    await expect(actStop(p, { kind: "stop", reason: "x" }, at("stopping"))).rejects.toThrow(ProofRunnerError);
    expect(invoked).toEqual([]);
  });
});
