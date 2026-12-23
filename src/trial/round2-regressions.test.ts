import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { canonical } from "../policy/canonical.js";
import { authorityFor } from "./admission.js";
import { productionManifest as manifest, productionArtifacts, productionAuthorities } from "./artifacts.js";
import type { AttemptRecord, ManifestLimits, Scope } from "./contract.js";
import { emitManifest, readManifest } from "./manifest-schema.js";
import { assertFrozenOperation, frozenOperations } from "./operations.js";
import { distributionReportInput, projectDistribution, validateProjection } from "./projections.js";
import { summarizeLedger } from "./receipts.js";
import { classicPolicyNames, classifyResponse, constructRequest, validateHeaders, validateResponse } from "./wire.js";
import { type ReportEvidence, readWorkerReport } from "./worker-schema.js";

vi.mock(import("./operations.js"), async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, assertFrozenOperation: vi.fn(actual.assertFrozenOperation) };
});

const scope: Scope = { account: "000000000001", partition: "aws", region: "us-east-1" };
const artifacts = productionArtifacts();
const release = {
  release: "fixture",
  manifestSha256: artifacts.manifest.sha256,
  authoritySha256: artifacts.authorities.sha256,
};
const operation = "pq.elbv2.load-balancers";
const operationEntry = frozenOperations.find(({ id }) => id === operation);
const authority = operationEntry && authorityFor(productionAuthorities, operationEntry, scope);
if (!operationEntry || !authority) throw new Error("missing fixture operation or authority");
const requestArgs = [operationEntry, authority, scope, {}, null] as const;
const attempts: AttemptRecord[] = [1, 2].map((ordinal) => ({
  run: "first",
  ordinal,
  parent: "root",
  generation: 1,
  manifestSha256: release.manifestSha256,
  operation,
  scope,
  page: ordinal,
  outcome: "complete",
}));
const receipts = [
  {
    operation,
    scope,
    manifestSha256: release.manifestSha256,
    attempted: 2,
    completed: 2,
    pages: 2,
    localRejections: 0,
    outcome: "complete",
  },
];
const base = {
  version: 1,
  command: "post-quantum",
  release,
  scope,
  observedAt: "2026-01-01T00:00:00Z",
  receipts,
  localRefusals: [],
  checks: [],
};
const witness = (records: readonly AttemptRecord[]) => ({
  attemptCount: records.length,
  localRefusalCount: 0,
  localRefusalsSha256: createHash("sha256").update("[]").digest("hex"),
  attemptsSha256: createHash("sha256").update(canonical(records)).digest("hex"),
});
const expected = {
  release,
  manifestSha256: release.manifestSha256,
  manifest,
  admittedScopes: [scope],
  ledger: witness(attempts),
};
const decode = (report: unknown, evidence: ReportEvidence = expected) =>
  readWorkerReport(Buffer.from(canonical(report)), evidence);

describe("verified report receipts", () => {
  it("requires a caller ledger even when the report can supply its own seal", () => {
    const { ledger: _ledger, ...withoutLedger } = expected;
    const report = { ...base, attempts };
    expect(decode(report)).toEqual(report);
    for (const evidence of [
      withoutLedger,
      { ...withoutLedger, ledger: undefined },
      {
        ...withoutLedger,
        ledger: null,
      },
      { ...withoutLedger, ledger: {} },
    ]) {
      expect(() => decode(report, evidence as unknown as ReportEvidence)).toThrow("MISSING_LEDGER_EVIDENCE");
    }
  });

  it("refuses a wire failure with zero charged attempts", () => {
    expect(() =>
      decode(
        {
          ...base,
          attempts: [],
          receipts: [{ ...receipts[0], attempted: 0, completed: 0, pages: 0, outcome: "unavailable" }],
        },
        { ...expected, ledger: witness([]) },
      ),
    ).toThrow("WIRE_FAILURE_WITHOUT_ATTEMPT");
  });
  it("refuses one removed attempt", () => {
    expect(() => decode({ ...base, attempts: attempts.slice(0, 1) })).toThrow("ATTEMPT_COUNT_MISMATCH");
  });
  it("refuses reordered attempts", () => {
    expect(() => decode({ ...base, attempts: [...attempts].reverse() })).toThrow("ATTEMPT_ORDINAL_MISMATCH");
  });
  it("refuses an unknown operation inserted into the attempt sequence", () => {
    expect(() =>
      decode({ ...base, attempts: [...attempts, { ...attempts[0], ordinal: 3, operation: "fiction" }] }),
    ).toThrow("UNADMITTED_OPERATION");
  });
  it("refuses a ledger witness from another run", () => {
    const other = attempts.map((attempt) => ({ ...attempt, run: "other" }));
    expect(() => decode({ ...base, attempts }, { ...expected, ledger: witness(other) })).toThrow(
      "ATTEMPT_DIGEST_MISMATCH",
    );
  });
  it("refuses a summary that differs from the charged attempts", () => {
    expect(() => decode({ ...base, attempts, receipts: [{ ...receipts[0], completed: 1 }] })).toThrow(
      "RECEIPT_SUMMARY_MISMATCH",
    );
  });

  it("checks report release and admitted scope against caller evidence", () => {
    expect(() => decode({ ...base, attempts, release: { ...release, release: "other" } })).toThrow(
      "REPORT_RELEASE_MISMATCH",
    );
    expect(() => decode({ ...base, attempts: [{ ...attempts[0], scope: { ...scope, region: "us-west-2" } }] })).toThrow(
      "UNADMITTED_SCOPE",
    );
  });

  it("accepts a sealed local refusal without charging an attempt", () => {
    const localRefusals = [
      { run: "first", operation, scope, manifestSha256: release.manifestSha256, reason: "phase" as const },
    ];
    const report = {
      ...base,
      attempts: [],
      localRefusals,
      receipts: [{ ...receipts[0], attempted: 0, completed: 0, pages: 0, localRejections: 1, outcome: "refused" }],
    };
    expect(decode(report, { ...expected, ledger: summarizeLedger([], localRefusals) })).toEqual(report);
  });
});

describe("effective signed limits", () => {
  const bytes = emitManifest({
    ...manifest,
    limits: { ...manifest.limits, wireBytes: 1, frameBytes: 1, reportBytes: 1 },
  });
  const limited = readManifest(bytes.bytes);
  const limits = limited.limits;
  it("requires limits at runtime on every bounded reading path", () => {
    const response = { status: 200, headers: {}, body: Buffer.from("{}") };
    const distribution = {
      id: "fixture",
      domain: "fixture.example.test",
      status: "Deployed",
      mode: null,
      enabled: true,
      staging: false,
      continuousDeploymentPolicyId: null,
      aliases: [],
      certificate: null,
      origins: [],
      groups: [],
      routes: [],
    };
    const withTrailingLimits =
      (fn: (...args: never[]) => unknown, ...prefix: unknown[]) =>
      (...args: [ManifestLimits?]) =>
        Reflect.apply(fn, undefined, [...prefix, ...args]);
    const cases = [
      { name: "constructRequest", call: withTrailingLimits(constructRequest, ...requestArgs) },
      { name: "classicPolicyNames", call: withTrailingLimits(classicPolicyNames, []) },
      { name: "classifyResponse", call: withTrailingLimits(classifyResponse, operationEntry, response) },
      { name: "validateResponse", call: withTrailingLimits(validateResponse, response) },
      {
        name: "validateHeaders",
        call: (...args: [ManifestLimits?]) =>
          Reflect.apply(validateHeaders, undefined, args.length ? [{}, args[0], false] : [{}]),
      },
      { name: "validateProjection", call: withTrailingLimits(validateProjection, operation, []) },
      { name: "projectDistribution", call: withTrailingLimits(projectDistribution, distribution, () => "fixture") },
      { name: "distributionReportInput", call: withTrailingLimits(distributionReportInput, distribution) },
      {
        name: "readWorkerReport",
        call: (...args: [ManifestLimits?]) => {
          const { limits: _limits, ...rest } = manifest;
          const candidate = args.length ? { ...rest, limits: args[0] } : rest;
          return decode({ ...base, attempts }, { ...expected, manifest: candidate as typeof manifest });
        },
      },
    ];
    for (const { name, call } of cases) {
      expect(() => call(manifest.limits), name).not.toThrow();
      expect.soft(() => call(), `${name}: omitted limits`).toThrow();
      expect.soft(() => call(undefined), `${name}: undefined limits`).toThrow();
    }
  });

  it("refuses a two-byte successful provider body", () => {
    const operation = manifest.operations.find(({ id }) => id === "pq.elbv2.load-balancers");
    if (!operation) throw new Error("missing fixture operation");
    expect(() => classifyResponse(operation, { status: 200, headers: {}, body: Buffer.from("{}") }, limits)).toThrow(
      "WIRE_BYTES_LIMIT",
    );
  });
  it("refuses a projection over one byte", () => {
    expect(() =>
      validateProjection(
        "pq.cloudfront.origin-access-control",
        { signingBehavior: "always", originType: "s3" },
        limits,
      ),
    ).toThrow("FRAME_BYTES_LIMIT");
  });
  it("refuses a report over the signed ceiling", () => {
    const bound = { ...release, manifestSha256: bytes.sha256 };
    expect(() =>
      decode(
        { ...base, release: bound, attempts: [] },
        {
          ...expected,
          release: bound,
          manifestSha256: bytes.sha256,
          manifest: limited,
          ledger: witness([]),
        },
      ),
    ).toThrow("REPORT_BYTES_LIMIT");
  });
  it.each([manifest.limits.wireBytes + 1, 0, -1, 1.5])("refuses signed wireBytes %s by name", (wireBytes) => {
    expect(() => emitManifest({ ...manifest, limits: { ...manifest.limits, wireBytes } })).toThrow(
      "INVALID_LIMIT: wireBytes",
    );
  });
});

describe("frozen wire identity", () => {
  it("uses one frozen operation table for manifest validation and request construction", () => {
    const lookup = vi.mocked(assertFrozenOperation);
    lookup.mockClear();
    emitManifest(manifest);
    expect(lookup.mock.results).toHaveLength(frozenOperations.length);
    for (const [index, result] of lookup.mock.results.entries()) {
      expect(result.value).toBe(frozenOperations[index]);
    }
    lookup.mockClear();
    constructRequest(...requestArgs, manifest.limits);
    expect.soft(lookup.mock.results.map(({ value }) => value)).toHaveLength(1);
    expect.soft(lookup.mock.results[0]?.value).toBe(operationEntry);

    const trial = new URL("./", import.meta.url);
    // Operation IDs also identify projections and may be built from fragments.
    // The Query action literals identify wire descriptors in either table representation.
    const actions = frozenOperations.flatMap(({ wire }) => (wire.protocol === "query" ? [wire.action] : []));
    const definitions = readdirSync(trial, { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts"))
      .filter((file) => {
        const source = readFileSync(new URL(file, trial), "utf8");
        return actions.some((action) => source.includes(`"${action}"`) || source.includes(`'${action}'`));
      });
    expect(definitions.sort()).toEqual(["operations.ts"]);
  });

  it.each([
    ["pq.elbv2.load-balancers", "action", "FictionalRead"],
    ["pq.elbv2.load-balancers", "version", "2099-01-01"],
    ["pq.cloudfront.distributions", "path", "/fictional"],
  ])("refuses %s with fictional %s", (id, field, value) => {
    const operations = manifest.operations.map((op) =>
      op.id === id ? { ...op, wire: { ...op.wire, [field]: value } } : op,
    );
    expect(() => emitManifest({ ...manifest, operations })).toThrow(`FROZEN_OPERATION_MISMATCH: ${id} wire.${field}`);
  });
  it.each(manifest.operations)("refuses a changed wire field for $id", (op) => {
    const operations = manifest.operations.map((entry) =>
      entry.id === op.id
        ? {
            ...op,
            wire:
              op.wire.protocol === "query"
                ? { ...op.wire, action: "FictionalRead" }
                : { ...op.wire, path: "/fictional" },
          }
        : entry,
    );
    expect(() => emitManifest({ ...manifest, operations })).toThrow(`FROZEN_OPERATION_MISMATCH: ${op.id} wire.`);
  });
});
