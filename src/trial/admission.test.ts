import { describe, expect, it, vi } from "vitest";
import { Admission, type AdmissionRequest, type BrokerState, inventoryScopes } from "./admission.js";
import { productionManifest as manifest, productionArtifacts, productionAuthorities as table } from "./artifacts.js";
import type { AttemptOutcome, WorkerBinding } from "./contract.js";
import { emitManifest } from "./manifest-schema.js";

const scope = { account: "000000000001", partition: "aws", region: "us-east-1" } as const;
const west = { ...scope, region: "us-west-2" };
const artifact = productionArtifacts();
const worker: WorkerBinding = {
  version: 1,
  command: "try",
  scope,
  release: {
    release: "fixture",
    manifestSha256: artifact.manifest.sha256,
    authoritySha256: artifact.authorities.sha256,
  },
};
const ready: BrokerState = { acknowledged: true, mfaEligible: false, phase: "inventory", generation: 1 };
const inventory = "pq.elbv2.load-balancers";
const base: AdmissionRequest = {
  worker,
  authority: "elasticloadbalancing",
  operation: inventory,
  input: {},
  handles: {},
  parent: "root",
  page: null,
  pageNumber: 1,
  retryOf: null,
};
const identity = { ...base, operation: "sts.identity", authority: "sts", pageNumber: null };
const complete = async (): Promise<AttemptOutcome> => Promise.resolve("complete");
const pqBinding = { ...worker, command: "post-quantum" as const };
const activate = (ledger: Admission, binding = worker, generation = 1) =>
  ledger.admit({ ...identity, worker: binding }, { ...ready, phase: "identity", generation }, complete);

function pageRequest(number: number, generation = 1): AdmissionRequest {
  return {
    ...base,
    worker: pqBinding,
    pageNumber: number,
    page:
      number === 1
        ? null
        : {
            token: String(number).padStart(32, "x"),
            binding: {
              scope,
              run: "fixture",
              generation,
              kind: "page",
              producer: inventory,
              consumer: inventory,
              parent: "root",
            },
          },
  };
}

describe("local read admission", () => {
  it("records a local refusal separately from a pre-header failure, a page retry and an MFA retry", async () => {
    const ledger = new Admission(manifest, table, pqBinding, "fixture");
    const sent = vi.fn(complete);
    await expect(ledger.admit({ ...base, worker: pqBinding }, ready, sent)).resolves.toMatchObject({
      kind: "refused",
      refusal: { reason: "phase", manifestSha256: pqBinding.release.manifestSha256 },
    });
    expect(sent).not.toHaveBeenCalled();
    await activate(ledger, pqBinding);
    const captured = vi.fn();
    await ledger.admit(pageRequest(1), ready, (_operation, _authority, admission) => {
      captured(admission, ledger.admissions.at(-1), ledger.summary(inventory, scope).attempted);
      return Promise.reject(new Error("before headers"));
    });
    expect(captured).toHaveBeenCalledWith(ledger.admissions.at(-1), ledger.admissions.at(-1), 1);
    const retry = await ledger.admit({ ...pageRequest(1), parent: "another" }, ready, async () => "throttled");
    if (retry.kind !== "admitted") throw Error("missing original attempt");
    await ledger.admit({ ...pageRequest(1), parent: "another", retryOf: retry.attempt.ordinal }, ready, complete);
    expect(ledger.records.map(({ ordinal, outcome }) => [ordinal, outcome])).toEqual([
      [1, "complete"],
      [2, "unavailable"],
      [3, "throttled"],
      [4, "complete"],
    ]);
    expect(ledger.summary(inventory, scope)).toMatchObject({ attempted: 3, completed: 1, localRejections: 1 });

    const tryManifest = {
      ...manifest,
      operations: manifest.operations.map((op) => (op.id === inventory ? { ...op, commands: ["try" as const] } : op)),
    };
    const trial = { ...worker, release: { ...worker.release, manifestSha256: emitManifest(tryManifest).sha256 } };
    const mfa = new Admission(tryManifest, table, trial, "fixture");
    await activate(mfa, trial);
    const call = { ...base, worker: trial };
    const denied = await mfa.admit(call, ready, async () => "denied");
    if (denied.kind !== "admitted") throw Error("missing denial");
    await mfa.admit(
      { ...identity, worker: trial, operation: "sts.mfa" },
      { ...ready, phase: "mfa", mfaEligible: true },
      complete,
    );
    await activate(mfa, trial, 2);
    await mfa.admit(
      { ...call, retryOf: denied.attempt.ordinal },
      { ...ready, generation: 2, mfaEligible: true },
      complete,
    );
    expect(mfa.records.map(({ operation, generation, ordinal }) => [operation, generation, ordinal])).toEqual([
      ["sts.identity", 1, 1],
      [inventory, 1, 2],
      ["sts.mfa", 1, 3],
      ["sts.identity", 2, 4],
      [inventory, 2, 5],
    ]);
  });

  it("refuses wrong release, phase, authority, unsupported MFA and unacknowledged inventory before admission", async () => {
    const ledger = new Admission(manifest, table, pqBinding, "fixture");
    await activate(ledger, pqBinding);
    const request = pageRequest(1);
    const send = vi.fn(complete);
    for (const [input, state, reason] of [
      [{ ...request, worker: { ...pqBinding, release: { ...pqBinding.release, release: "wrong" } } }, ready, "release"],
      [request, { ...ready, phase: "identity" }, "phase"],
      [{ ...request, authority: "sts" }, ready, "operation"],
      [request, { ...ready, acknowledged: false }, "phase"],
      [{ ...request, input: { undeclared: true } }, ready, "input"],
    ] as const) {
      await expect(ledger.admit(input, state, send)).resolves.toMatchObject({ refusal: { reason } });
    }
    const trial = new Admission(manifest, table, worker, "fixture");
    await expect(
      trial.admit({ ...identity, operation: "sts.mfa" }, { ...ready, phase: "mfa" }, send),
    ).resolves.toMatchObject({ refusal: { reason: "phase" } });
    expect(send).not.toHaveBeenCalled();
  });

  it("refuses wrong consumers, stale run or generation, and consumed continuations", async () => {
    const ledger = new Admission(manifest, table, pqBinding, "fixture");
    await activate(ledger, pqBinding);
    await ledger.admit(pageRequest(1), ready, complete);
    const second = pageRequest(2);
    if (!second.page) throw Error("fixture requires a page");
    const send = vi.fn(complete);
    for (const binding of [
      { ...second.page.binding, consumer: "pq.classic.load-balancers" },
      { ...second.page.binding, run: "stale" },
      { ...second.page.binding, generation: 0 },
    ]) {
      await expect(ledger.admit({ ...second, page: { ...second.page, binding } }, ready, send)).resolves.toMatchObject({
        refusal: { reason: "handle" },
      });
    }
    await ledger.admit(second, ready, complete);
    await expect(ledger.admit(second, ready, send)).resolves.toMatchObject({ refusal: { reason: "handle" } });
    expect(send).not.toHaveBeenCalled();
  });

  it("reports partial coverage at page 41 and at the second throttle retry", async () => {
    const ledger = new Admission(manifest, table, pqBinding, "fixture");
    await activate(ledger, pqBinding);
    for (let page = 1; page <= 40; page++) {
      await expect(ledger.admit(pageRequest(page), ready, complete)).resolves.toMatchObject({ kind: "admitted" });
    }
    const send = vi.fn(complete);
    await expect(ledger.admit(pageRequest(41), ready, send)).resolves.toMatchObject({
      coverage: { status: "partial", completedPages: 40, next: expect.stringContaining("Region") },
    });
    const retryLedger = new Admission(manifest, table, pqBinding, "fixture");
    await activate(retryLedger, pqBinding);
    await retryLedger.admit(pageRequest(1), ready, async () => "throttled");
    await retryLedger.admit({ ...pageRequest(1), retryOf: 2 }, ready, async () => "throttled");
    await expect(retryLedger.admit({ ...pageRequest(1), retryOf: 3 }, ready, send)).resolves.toMatchObject({
      coverage: { status: "partial", completedPages: 0 },
    });
    expect(send).not.toHaveBeenCalled();
  });

  it("charges regional and aggregate budgets across two regions and schedules global CloudFront once", async () => {
    const capped = { ...manifest, familyLimits: { ...manifest.familyLimits, elbv2: { regional: 2, aggregate: 3 } } };
    const binding = { ...pqBinding, release: { ...pqBinding.release, manifestSha256: emitManifest(capped).sha256 } };
    const ledger = new Admission(capped, table, binding, "fixture", [scope.region, west.region]);
    await activate(ledger, binding);
    const send = vi.fn(complete);
    for (const [index, region] of [scope, scope, west, west].entries()) {
      const request = { ...base, parent: String(index), worker: { ...binding, scope: region } };
      const outcome = await ledger.admit(request, ready, send);
      expect(outcome.kind).toBe(index === 3 ? "refused" : "admitted");
    }
    expect(send).toHaveBeenCalledTimes(3);
    const cf = manifest.operations.find(({ id }) => id === "pq.cloudfront.distributions");
    if (!cf) throw Error("missing CloudFront");
    expect(inventoryScopes(table, cf, [scope, west])).toEqual([scope]);
    expect(inventoryScopes(table, cf, [{ ...scope, partition: "aws-us-gov", region: "us-gov-west-1" }])).toEqual([]);
  });
});
